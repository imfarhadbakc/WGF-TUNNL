package com.zaneschepke.wireguardautotunnel.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.zaneschepke.wireguardautotunnel.feature.windscribe.WindscribeApi
import com.zaneschepke.wireguardautotunnel.feature.windscribe.WindscribeStore
import com.zaneschepke.wireguardautotunnel.feature.windscribe.WindscribeSync
import com.zaneschepke.wireguardautotunnel.feature.windscribe.WsAuthChallenge
import com.zaneschepke.wireguardautotunnel.feature.windscribe.WsError
import com.zaneschepke.wireguardautotunnel.feature.windscribe.WsException
import com.zaneschepke.wireguardautotunnel.feature.windscribe.WsSession
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class WindscribeUiState(
    val busy: Boolean = false,
    val session: WsSession? = null,
    val captchaArt: String? = null,
    val error: String? = null,
    val message: String? = null,
    val tunnelCount: Int? = null,
)

class WindscribeViewModel(
    private val api: WindscribeApi,
    private val store: WindscribeStore,
    private val sync: WindscribeSync,
) : ViewModel() {
    private val _state = MutableStateFlow(WindscribeUiState(session = store.load()?.session))
    val state: StateFlow<WindscribeUiState> = _state

    private var challenge: WsAuthChallenge? = null

    /**
     * First tap: request the captcha. If Windscribe does not ask for one,
     * log in right away; otherwise show the captcha and wait for the answer.
     */
    fun startLogin(username: String, password: String, twoFaCode: String) {
        if (_state.value.busy) return
        if (username.isBlank() || password.isEmpty()) {
            _state.update { it.copy(error = "نام کاربری و رمز عبور را وارد کن.") }
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(busy = true, error = null, message = null) }
            try {
                val auth = api.requestAuth(username)
                challenge = auth
                if (auth.captchaArt == null) {
                    doLogin(username, password, twoFaCode, captchaSolution = "")
                } else {
                    _state.update {
                        it.copy(
                            busy = false,
                            captchaArt = auth.captchaArt,
                            message = "کد کپچا را از روی شکل بخوان و وارد کن، بعد «ورود» را بزن.",
                        )
                    }
                }
            } catch (e: WsException) {
                fail(e)
            } catch (e: Exception) {
                failUnknown(e)
            }
        }
    }

    fun submitCaptcha(
        username: String,
        password: String,
        twoFaCode: String,
        captchaSolution: String,
    ) {
        if (_state.value.busy) return
        if (challenge == null) {
            startLogin(username, password, twoFaCode)
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(busy = true, error = null, message = null) }
            try {
                doLogin(username, password, twoFaCode, captchaSolution)
            } catch (e: WsException) {
                // A wrong captcha usually burns the token; force a fresh one.
                if (e.error == WsError.CAPTCHA) {
                    challenge = null
                    _state.update { it.copy(captchaArt = null) }
                }
                fail(e)
            } catch (e: Exception) {
                failUnknown(e)
            }
        }
    }

    private suspend fun doLogin(
        username: String,
        password: String,
        twoFaCode: String,
        captchaSolution: String,
    ) {
        val auth = challenge ?: throw WsException(WsError.CONFIG)
        val session = api.login(username, password, twoFaCode, auth, captchaSolution)
        challenge = null
        val count = sync.provision(session)
        _state.update {
            it.copy(
                busy = false,
                session = session,
                captchaArt = null,
                tunnelCount = count,
                message =
                    "وارد شدی. $count تونل Windscribe ساخته/به‌روز شد؛ " +
                        "از تب تونل‌ها می‌توانی وصل شوی.",
            )
        }
    }

    fun refreshServers() {
        val session = _state.value.session ?: return
        if (_state.value.busy) return
        viewModelScope.launch {
            _state.update { it.copy(busy = true, error = null, message = null) }
            try {
                val fresh =
                    try {
                        api.refreshSession(session)
                    } catch (e: WsException) {
                        if (e.error == WsError.AUTH) {
                            store.clear()
                            _state.update { it.copy(session = null) }
                            throw WsException(WsError.AUTH)
                        }
                        if (e.error == WsError.NETWORK) session else throw e
                    }
                val count = sync.provision(fresh)
                _state.update {
                    it.copy(
                        busy = false,
                        session = fresh,
                        tunnelCount = count,
                        message = "$count تونل Windscribe به‌روز شد. تغییرات دستی تو حفظ شد.",
                    )
                }
            } catch (e: WsException) {
                fail(e)
            } catch (e: Exception) {
                failUnknown(e)
            }
        }
    }

    fun logout() {
        store.clear()
        challenge = null
        _state.update {
            WindscribeUiState(
                message = "از حساب Windscribe خارج شدی. تونل‌های ساخته‌شده سر جایشان می‌مانند."
            )
        }
    }

    private fun fail(e: WsException) {
        _state.update { it.copy(busy = false, error = errorMessage(e)) }
    }

    private fun failUnknown(e: Exception) {
        _state.update {
            it.copy(busy = false, error = "خطای پیش‌بینی‌نشده: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun errorMessage(e: WsException): String {
        val base =
            when (e.error) {
                WsError.NETWORK ->
                    "اتصال به سرور Windscribe برقرار نشد. اینترنت را بررسی کن؛ " +
                        "اگر VPN یا Kill Switch روشن است، اول خاموشش کن و دوباره تلاش کن."
                WsError.AUTH -> "نام کاربری یا رمز عبور اشتباه است، یا نشست منقضی شده. دوباره وارد شو."
                WsError.TWO_FA -> "کد دومرحله‌ای لازم است یا اشتباه وارد شده."
                WsError.CAPTCHA -> "کپچا اشتباه بود. دوباره تلاش کن تا کپچای تازه بگیری."
                WsError.CAPTCHA_PICTURE -> "تصویر کپچا خوانا نبود. دوباره تلاش کن."
                WsError.ACCOUNT_UNAVAILABLE -> "حساب در دسترس نیست (شاید محدود یا غیرفعال شده)."
                WsError.RATE_LIMITED -> "تلاش‌های ورود زیاد شده؛ کمی صبر کن و دوباره تلاش کن."
                WsError.KEY_LIMIT ->
                    "سقف کلیدهای وایرگارد حسابت پر شده. از سایت Windscribe کلیدهای قدیمی را حذف کن."
                WsError.NO_SERVERS -> "برای حسابت سرور وایرگاردی پیدا نشد."
                WsError.CONFIG -> "پاسخ Windscribe قابل فهم نبود؛ شاید API عوض شده باشد."
            }
        return if (e.apiCode != 0) "$base (کد ${e.apiCode})" else base
    }
}
