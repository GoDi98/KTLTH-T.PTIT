package com.example.passwordmanager.service;

import com.example.passwordmanager.entity.AppUser;
import com.example.passwordmanager.entity.VaultEntry;
import com.example.passwordmanager.repository.VaultEntryRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/**
 * Bộ kiểm thử đơn vị (JUnit 5 + Mockito) cho {@link BackupService}:
 * kiểm tra luồng xuất tệp mã hóa {@code .svault} và khôi phục chế độ gộp bỏ qua bản ghi trùng.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
class BackupServiceTest {

    private static final String TEST_KEY_32B =
            Base64.getEncoder().encodeToString("abcdef0123456789abcdef0123456789".getBytes());

    @Test
    void exportAndRestoreMergesOnlyNonDuplicateEntries() throws Exception {
        CryptoService crypto = new CryptoService(TEST_KEY_32B);
        VaultEntryRepository repo = mock(VaultEntryRepository.class);
        VaultService vault = mock(VaultService.class);
        BackupService backupService = new BackupService(repo, vault, crypto, new ObjectMapper());

        AppUser user = new AppUser();
        user.setUsername("dinh");

        VaultEntry existingGmail = new VaultEntry();
        existingGmail.setServiceName("Gmail");
        existingGmail.setLoginUsername("dinh@gmail.com");

        VaultEntry newGithub = new VaultEntry();
        newGithub.setServiceName("GitHub");
        newGithub.setLoginUsername("dinhptit");

        when(vault.list(1L, null)).thenReturn(List.of(existingGmail, newGithub));
        when(vault.password(existingGmail)).thenReturn("GmailPass@123");
        when(vault.note(existingGmail)).thenReturn("Email chính");
        when(vault.password(newGithub)).thenReturn("GithubPass@456");
        when(vault.note(newGithub)).thenReturn("Code repo");

        // 1. Xuất tệp sao lưu .svault mã hóa
        byte[] backupBytes = backupService.exportVault(1L);
        String rawText = new String(backupBytes);
        assertFalse(rawText.contains("GmailPass@123"), "Tệp sao lưu không được chứa mật khẩu văn bản rõ");

        // 2. Giả lập trong DB đã có sẵn Gmail, chỉ thiếu GitHub
        when(repo.findByUserIdOrderByUpdatedAtDesc(1L)).thenReturn(List.of(existingGmail));

        int added = backupService.restore(1L, user, backupBytes);

        assertEquals(1, added, "Chỉ được thêm 1 bản ghi GitHub mới, bỏ qua Gmail trùng");
        verify(vault, times(1)).add(user, "GitHub", "dinhptit", "GithubPass@456", "Code repo");
        verify(vault, never()).add(eq(user), eq("Gmail"), any(), any(), any());
    }
}
