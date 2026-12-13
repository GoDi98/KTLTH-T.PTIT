/**
 * Chuyển đổi trạng thái ẩn/hiện cho ô nhập mật khẩu theo mã phần tử HTML.
 *
 * @param {string} id - Thuộc tính id của thẻ input mật khẩu.
 */
function togglePassword(id) {
    const input = document.getElementById(id);
    if (input) {
        input.type = (input.type === 'password') ? 'text' : 'password';
    }
}
