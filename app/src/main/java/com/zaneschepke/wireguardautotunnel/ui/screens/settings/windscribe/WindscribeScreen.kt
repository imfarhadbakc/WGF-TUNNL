package com.zaneschepke.wireguardautotunnel.ui.screens.settings.windscribe

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.zaneschepke.wireguardautotunnel.R
import com.zaneschepke.wireguardautotunnel.viewmodel.WindscribeViewModel
import org.koin.androidx.compose.koinViewModel

@Composable
fun WindscribeScreen(viewModel: WindscribeViewModel = koinViewModel()) {
    val state by viewModel.state.collectAsState()
    var username by rememberSaveable { mutableStateOf("") }
    var password by rememberSaveable { mutableStateOf("") }
    var twoFa by rememberSaveable { mutableStateOf("") }
    var captcha by rememberSaveable { mutableStateOf("") }

    Column(
        modifier =
            Modifier.fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier =
                    Modifier.size(64.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(Color(0xFF0B2233)),
                contentAlignment = Alignment.Center,
            ) {
                Image(
                    painter = painterResource(R.drawable.ic_launcher_foreground),
                    contentDescription = null,
                    modifier = Modifier.size(56.dp),
                )
            }
            Column(modifier = Modifier.padding(start = 12.dp)) {
                Text("حساب Windscribe", style = MaterialTheme.typography.titleLarge)
                Text(
                    "ورود با حساب خودت و ساخت خودکار تونل‌های وایرگارد",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }

        state.error?.let {
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(
                    it,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }
        state.message?.let {
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(it, modifier = Modifier.padding(12.dp))
            }
        }
        if (state.busy) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(modifier = Modifier.size(22.dp))
                Text("  در حال انجام…", style = MaterialTheme.typography.bodyMedium)
            }
        }

        val session = state.session
        if (session == null) {
            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                label = { Text("نام کاربری Windscribe") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("رمز عبور") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = twoFa,
                onValueChange = { twoFa = it },
                label = { Text("کد دومرحله‌ای (اگر داری)") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(),
            )

            val art = state.captchaArt
            if (art != null) {
                Text("کپچا:", style = MaterialTheme.typography.titleMedium)
                Box(
                    modifier =
                        Modifier.fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(Color(0xFF101418))
                            .horizontalScroll(rememberScrollState())
                            .padding(10.dp)
                ) {
                    Text(
                        art,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 9.sp,
                        lineHeight = 10.sp,
                        color = Color(0xFF7CFC9A),
                        softWrap = false,
                    )
                }
                OutlinedTextField(
                    value = captcha,
                    onValueChange = { captcha = it },
                    label = { Text("پاسخ کپچا") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        viewModel.submitCaptcha(username, password, twoFa, captcha)
                    },
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("ورود و ساخت تونل‌ها")
                }
                OutlinedButton(
                    onClick = { viewModel.startLogin(username, password, twoFa) },
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("کپچای تازه")
                }
            } else {
                Button(
                    onClick = { viewModel.startLogin(username, password, twoFa) },
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("ورود")
                }
            }
            Text(
                "رمز عبورت فقط برای خود Windscribe فرستاده می‌شود و در برنامه ذخیره نمی‌شود. " +
                    "اگر VPN یا Kill Switch روشن است، برای ورود اول خاموشش کن.",
                style = MaterialTheme.typography.bodySmall,
            )
        } else {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text("کاربر: ${session.username}", style = MaterialTheme.typography.titleMedium)
                    Text(if (session.premium) "نوع حساب: پولی (Pro)" else "نوع حساب: رایگان")
                    if (session.plan.isNotBlank()) Text("پلن: ${session.plan}")
                    if (session.email.isNotBlank()) Text("ایمیل: ${session.email}")
                    val used = session.trafficUsedBytes
                    val max = session.trafficMaxBytes
                    if (used != null) {
                        Text(
                            "مصرف: ${formatBytes(used)}" +
                                if (max != null) " از ${formatBytes(max)}" else ""
                        )
                    }
                    if (session.expiry.isNotBlank()) Text("انقضا: ${session.expiry}")
                    state.tunnelCount?.let { Text("تونل‌های Windscribe: $it") }
                }
            }
            Button(
                onClick = { viewModel.refreshServers() },
                enabled = !state.busy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("به‌روزرسانی سرورها")
            }
            OutlinedButton(
                onClick = { viewModel.logout() },
                enabled = !state.busy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("خروج از حساب")
            }
            Text(
                "تونل‌ها در تب «تونل‌ها» هستند و با پیشوند Windscribe مشخص‌اند. " +
                    "پارامترهای آمِنزیا (Jc/Jmin/Jmax و I1 تا I5) را می‌توانی در ویرایشگر هر تونل عوض کنی؛ " +
                    "اما S1 تا S4 و H1 تا H4 را روی سرور Windscribe تغییر نده، وگرنه اتصال برقرار نمی‌شود.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

private fun formatBytes(bytes: Long): String {
    val gb = bytes / 1_000_000_000.0
    return if (gb >= 0.1) "%.2f گیگابایت".format(gb)
    else "%.1f مگابایت".format(bytes / 1_000_000.0)
}
