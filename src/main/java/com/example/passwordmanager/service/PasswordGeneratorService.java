package com.example.passwordmanager.service;

import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Dịch vụ sinh mật khẩu ngẫu nhiên an toàn mật mã sử dụng {@link SecureRandom}.
 * Hỗ trợ tùy chọn độ dài từ 12 đến 64 ký tự và 4 nhóm ký tự đã loại bỏ các ký tự
 * dễ gây nhầm lẫn thị giác ({@code I, O, l, 0, 1}), đảm bảo mỗi nhóm được chọn
 * xuất hiện ít nhất một lần trước khi xáo trộn ngẫu nhiên toàn bộ chuỗi.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Service
public class PasswordGeneratorService {

    /** Độ dài mật khẩu tối thiểu được phép sinh. */
    public static final int MIN_LENGTH = 12;

    /** Độ dài mật khẩu tối đa được phép sinh. */
    public static final int MAX_LENGTH = 64;

    /** Nhóm chữ hoa đã loại bỏ ký tự dễ nhầm 'I' và 'O'. */
    private static final String UPPER_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ";

    /** Nhóm chữ thường đã loại bỏ ký tự dễ nhầm 'l'. */
    private static final String LOWER_CHARS = "abcdefghijkmnopqrstuvwxyz";

    /** Nhóm chữ số đã loại bỏ ký tự dễ nhầm '0' và '1'. */
    private static final String DIGIT_CHARS = "23456789";

    /** Nhóm ký tự đặc biệt an toàn khi nhập liệu trên bàn phím tiêu chuẩn. */
    private static final String SYMBOL_CHARS = "!@#$%^&*()-_=+[]{}:,.?";

    /** Bộ sinh số ngẫu nhiên an toàn mật mã dùng chung (thread-safe trong JDK). */
    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * Sinh một mật khẩu ngẫu nhiên theo các tiêu chí người dùng cấu hình.
     *
     * @param length  độ dài mật khẩu (bắt buộc trong đoạn {@code [12, 64]})
     * @param upper   {@code true} để bao gồm chữ hoa (A–Z, trừ I, O)
     * @param lower   {@code true} để bao gồm chữ thường (a–z, trừ l)
     * @param digits  {@code true} để bao gồm chữ số (2–9)
     * @param symbols {@code true} để bao gồm ký tự đặc biệt
     * @return chuỗi mật khẩu ngẫu nhiên đã được xáo trộn
     * @throws IllegalArgumentException nếu độ dài ngoài phạm vi hoặc không chọn nhóm ký tự nào
     */
    public String generate(int length, boolean upper, boolean lower, boolean digits, boolean symbols) {
        if (length < MIN_LENGTH || length > MAX_LENGTH) {
            throw new IllegalArgumentException(
                    "Độ dài phải từ " + MIN_LENGTH + " đến " + MAX_LENGTH + " ký tự.");
        }

        StringBuilder pool = new StringBuilder();
        List<Character> chars = new ArrayList<>(length);

        // Đảm bảo có ít nhất 1 ký tự đại diện từ mỗi nhóm mà người dùng đã chọn
        if (upper) {
            pool.append(UPPER_CHARS);
            chars.add(UPPER_CHARS.charAt(RANDOM.nextInt(UPPER_CHARS.length())));
        }
        if (lower) {
            pool.append(LOWER_CHARS);
            chars.add(LOWER_CHARS.charAt(RANDOM.nextInt(LOWER_CHARS.length())));
        }
        if (digits) {
            pool.append(DIGIT_CHARS);
            chars.add(DIGIT_CHARS.charAt(RANDOM.nextInt(DIGIT_CHARS.length())));
        }
        if (symbols) {
            pool.append(SYMBOL_CHARS);
            chars.add(SYMBOL_CHARS.charAt(RANDOM.nextInt(SYMBOL_CHARS.length())));
        }

        if (pool.isEmpty()) {
            throw new IllegalArgumentException("Chọn ít nhất một nhóm ký tự.");
        }
        if (chars.size() > length) {
            throw new IllegalArgumentException("Độ dài không đủ cho các nhóm đã chọn.");
        }

        // Bổ sung ngẫu nhiên các vị trí còn lại từ tập ký tự tổng hợp
        while (chars.size() < length) {
            chars.add(pool.charAt(RANDOM.nextInt(pool.length())));
        }

        // Xáo trộn vị trí toàn bộ ký tự bằng SecureRandom để loại bỏ tính dự đoán vị trí đầu chuỗi
        Collections.shuffle(chars, RANDOM);

        StringBuilder result = new StringBuilder(length);
        for (char c : chars) {
            result.append(c);
        }
        return result.toString();
    }
}
