package com.example.passwordmanager.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Bộ kiểm thử đơn vị (JUnit 5) cho {@link TotpService} theo chuẩn RFC 6238 / RFC 4226.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
class TotpServiceTest {

    private final TotpService totp = new TotpService();

    @Test
    void newSecretGeneratesValid32CharBase32String() {
        String secret = totp.newSecret();
        assertEquals(32, secret.length());
        assertTrue(secret.matches("[A-Z2-7]{32}"));
    }

    @Test
    void provisioningUriFollowsKeyUriFormatAndEncodesUsername() {
        String secret = "JBSWY3DPEHPK3PXP";
        String uri = totp.provisioningUri("dinh+ptit@example.com", secret);

        assertTrue(uri.startsWith("otpauth://totp/SecureVault:"));
        assertTrue(uri.contains("secret=" + secret));
        assertTrue(uri.contains("issuer=SecureVault"));
        assertTrue(uri.contains("digits=6"));
        assertTrue(uri.contains("period=30"));
        assertFalse(uri.contains(" "), "URI không được chứa khoảng trắng chưa mã hóa");
    }

    @Test
    void verifyAcceptsCurrentAndAdjacentTimeSteps() {
        String secret = totp.newSecret();
        long step = 50_000_000L;

        String prevCode = totp.generate(secret, step - 1);
        String currCode = totp.generate(secret, step);
        String nextCode = totp.generate(secret, step + 1);
        String expiredCode = totp.generate(secret, step - 3);

        assertTrue(totp.verifyAtStep(secret, prevCode, step));
        assertTrue(totp.verifyAtStep(secret, currCode, step));
        assertTrue(totp.verifyAtStep(secret, nextCode, step));
        if (!expiredCode.equals(prevCode) && !expiredCode.equals(currCode) && !expiredCode.equals(nextCode)) {
            assertFalse(totp.verifyAtStep(secret, expiredCode, step));
        }
    }

    @Test
    void verifyRejectsMalformedCodes() {
        String secret = totp.newSecret();
        assertFalse(totp.verify(secret, null));
        assertFalse(totp.verify(secret, "12345"));
        assertFalse(totp.verify(secret, "abcdef"));
        assertFalse(totp.verify(null, "123456"));
    }
}
