package com.example.passwordmanager.service;

import org.springframework.stereotype.Service;

import java.util.regex.Pattern;

/**
 * Dịch vụ đánh giá độ mạnh mật khẩu cục bộ theo mô hình heuristic (thang điểm 0–100).
 * <p>
 * Tối ưu hóa: Biên dịch trước toàn bộ biểu thức chính quy thành hằng số {@code static final Pattern}
 * để tránh chi phí biên dịch lặp lại, đồng thời sử dụng {@code matcher().find()} cho mẫu lặp ký tự
 * để phát hiện chính xác chuỗi ký tự lặp xuất hiện ở bất kỳ vị trí nào trong mật khẩu.
 * </p>
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Service
public class PasswordStrengthService {

    /** Nhận diện có chứa ít nhất một chữ thường. */
    private static final Pattern LOWER_PATTERN = Pattern.compile("[a-z]");

    /** Nhận diện có chứa ít nhất một chữ hoa. */
    private static final Pattern UPPER_PATTERN = Pattern.compile("[A-Z]");

    /** Nhận diện có chứa ít nhất một chữ số. */
    private static final Pattern DIGIT_PATTERN = Pattern.compile("[0-9]");

    /** Nhận diện có chứa ít nhất một ký tự đặc biệt. */
    private static final Pattern SYMBOL_PATTERN = Pattern.compile("[^A-Za-z0-9]");

    /** Nhận diện các chuỗi mật khẩu phổ biến dễ bị đoán (không phân biệt hoa/thường). */
    private static final Pattern COMMON_PATTERN =
            Pattern.compile("(?i)(password|qwerty|123456|admin|letmein)");

    /** Nhận diện có chứa từ 4 ký tự giống nhau trở lên đứng liên tiếp ở bất kỳ vị trí nào. */
    private static final Pattern REPEAT_PATTERN = Pattern.compile("(.)\\1{3,}");

    /**
     * Đánh giá độ mạnh của một chuỗi mật khẩu và trả về điểm số, phân loại cùng khuyến nghị.
     *
     * @param password chuỗi mật khẩu cần kiểm tra
     * @return đối tượng bất biến {@link Result} gồm điểm (0–100), mức độ và lời khuyên
     */
    public Result evaluate(String password) {
        if (password == null || password.isEmpty()) {
            return new Result(0, "Chưa có mật khẩu", "Nhập mật khẩu để đánh giá.");
        }

        int score = 0;

        // 1. Cộng điểm theo độ dài mật khẩu
        if (password.length() >= 12) {
            score += 25;
        } else if (password.length() >= 8) {
            score += 15;
        }
        if (password.length() >= 16) {
            score += 10;
        }

        // 2. Cộng điểm theo mức độ đa dạng các nhóm ký tự
        if (LOWER_PATTERN.matcher(password).find()) {
            score += 15;
        }
        if (UPPER_PATTERN.matcher(password).find()) {
            score += 15;
        }
        if (DIGIT_PATTERN.matcher(password).find()) {
            score += 15;
        }
        if (SYMBOL_PATTERN.matcher(password).find()) {
            score += 20;
        }

        // 3. Trừ điểm phạt đối với mẫu phổ biến và chuỗi ký tự lặp liên tiếp
        if (COMMON_PATTERN.matcher(password).find()) {
            score -= 30;
        }
        if (REPEAT_PATTERN.matcher(password).find()) {
            score -= 15;
        }

        // Giới hạn điểm số trong đoạn [0, 100]
        score = Math.max(0, Math.min(100, score));

        String level;
        String advice;
        if (score < 40) {
            level = "Yếu";
            advice = "Tăng độ dài, kết hợp nhiều nhóm ký tự và tránh chuỗi phổ biến.";
        } else if (score < 65) {
            level = "Trung bình";
            advice = "Nên dùng ít nhất 12 ký tự và bổ sung ký tự đặc biệt.";
        } else if (score < 85) {
            level = "Mạnh";
            advice = "Tốt. Có thể tăng độ dài để cải thiện thêm.";
        } else {
            level = "Rất mạnh";
            advice = "Độ phức tạp tốt; hãy dùng riêng cho một tài khoản.";
        }

        return new Result(score, level, advice);
    }

    /**
     * Đối tượng giá trị bất biến (Immutable Record) chứa kết quả đánh giá độ mạnh mật khẩu.
     *
     * @param score  điểm số đánh giá trong đoạn [0, 100]
     * @param level  nhãn phân loại mức độ (Yếu / Trung bình / Mạnh / Rất mạnh)
     * @param advice khuyến nghị cải thiện cho người dùng
     */
    public record Result(int score, String level, String advice) {
    }
}
