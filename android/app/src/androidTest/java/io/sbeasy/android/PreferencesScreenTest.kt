package io.sbeasy.android

import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import org.junit.Rule
import org.junit.Test

class PreferencesScreenTest {
    @get:Rule val compose = createComposeRule()

    @Test fun httpLoginConsentIsClearedWhenTheCenterChanges() {
        compose.setContent { ClientTheme { PreferencesScreen(onBack = {}) } }
        val address = compose.onNodeWithText("中心地址（推荐 HTTPS）")
        val consent = compose.onNodeWithText("我了解风险，允许本次通过 HTTP 登录并同步")
        val login = compose.onNodeWithText("登录中心账户")
        val center = "http://192.0.2.1:51821"
        address.performScrollTo().performTextReplacement(center)
        login.assertIsNotEnabled()
        consent.performScrollTo().assertIsOff().performClick()
        login.assertIsEnabled()
        address.performTextReplacement("http://192.0.2.2:51821")
        consent.assertIsOff()
        address.performTextReplacement(center)
        login.assertIsNotEnabled()
        address.performTextReplacement("https://panel.example")
        consent.assertDoesNotExist()
        login.assertIsEnabled()
    }
}
