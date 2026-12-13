package com.example.passwordmanager.controller;

import org.springframework.http.HttpStatus;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;

import java.util.NoSuchElementException;

/**
 * Bộ xử lý ngoại lệ toàn cục ({@code @ControllerAdvice}) giúp chuẩn hóa phản hồi lỗi
 * cho toàn bộ ứng dụng, tránh lộ chi tiết kỹ thuật (stack trace) hoặc trang Whitelabel mặc định.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@ControllerAdvice
public class GlobalExceptionHandler {

    /**
     * Xử lý ngoại lệ vi phạm quyền truy cập tài nguyên (ví dụ người dùng cố sửa/xóa Vault của người khác).
     *
     * @param ex    ngoại lệ {@link SecurityException}
     * @param model dữ liệu mô tả lỗi
     * @return trang lỗi thân thiện {@code error/error} kèm mã HTTP 403
     */
    @ExceptionHandler(SecurityException.class)
    @ResponseStatus(HttpStatus.FORBIDDEN)
    public String handleForbidden(SecurityException ex, Model model) {
        model.addAttribute("status", 403);
        model.addAttribute("title", "Truy cập bị từ chối");
        model.addAttribute("message", ex.getMessage() != null
                ? ex.getMessage()
                : "Bạn không có quyền thực hiện thao tác này.");
        return "error/error";
    }

    /**
     * Xử lý ngoại lệ không tìm thấy tài nguyên hoặc bản ghi trong cơ sở dữ liệu.
     *
     * @param ex    ngoại lệ {@link NoSuchElementException}
     * @param model dữ liệu mô tả lỗi
     * @return trang lỗi thân thiện {@code error/error} kèm mã HTTP 404
     */
    @ExceptionHandler(NoSuchElementException.class)
    @ResponseStatus(HttpStatus.NOT_FOUND)
    public String handleNotFound(NoSuchElementException ex, Model model) {
        model.addAttribute("status", 404);
        model.addAttribute("title", "Không tìm thấy dữ liệu");
        model.addAttribute("message", ex.getMessage() != null
                ? ex.getMessage()
                : "Tài nguyên bạn yêu cầu không tồn tại.");
        return "error/error";
    }

    /**
     * Xử lý ngoại lệ tham số đầu vào không hợp lệ chưa được bắt cục bộ tại Controller.
     *
     * @param ex    ngoại lệ {@link IllegalArgumentException}
     * @param model dữ liệu mô tả lỗi
     * @return trang lỗi thân thiện {@code error/error} kèm mã HTTP 400
     */
    @ExceptionHandler(IllegalArgumentException.class)
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    public String handleBadRequest(IllegalArgumentException ex, Model model) {
        model.addAttribute("status", 400);
        model.addAttribute("title", "Yêu cầu không hợp lệ");
        model.addAttribute("message", ex.getMessage() != null
                ? ex.getMessage()
                : "Dữ liệu gửi lên không đúng định dạng.");
        return "error/error";
    }
}
