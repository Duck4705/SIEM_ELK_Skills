"""Markup for the temporary, local login method selector."""

from html import escape


STYLE = """
:root{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;color:#17212f;background:#f5f6f8}
*{box-sizing:border-box}body{margin:0;min-width:0}button,input{font:inherit}
.topbar{background:#fff;border-bottom:1px solid #e1e5ea}
.topbar-inner{max-width:900px;margin:auto;padding:18px 28px;display:flex;align-items:center;gap:12px}
.mark{width:34px;height:34px;background:#1755a5;color:#fff;border-radius:6px;display:grid;place-items:center;font-size:14px;font-weight:750;letter-spacing:-.04em}
.brand{font-weight:680;font-size:15px;letter-spacing:-.02em}.brand span{display:block;font-weight:400;color:#647184;font-size:12px;letter-spacing:0;margin-top:2px}
main{max-width:900px;margin:0 auto;padding:48px 28px 70px}
.eyebrow{font-size:12px;font-weight:700;letter-spacing:.08em;color:#47617e;text-transform:uppercase;margin:0 0 12px}
h1{font-size:32px;line-height:1.18;letter-spacing:-.035em;margin:0 0 10px;font-weight:680}
.intro{color:#596778;line-height:1.6;margin:0 0 30px;font-size:15px}
.panel{background:#fff;border:1px solid #dce2e9;border-radius:8px;overflow:hidden;box-shadow:0 3px 12px rgba(27,42,62,.035)}
.context{padding:19px 24px;background:#fafbfc;border-bottom:1px solid #e3e7ec;display:grid;grid-template-columns:120px minmax(0,1fr);gap:14px;align-items:start}
.context-label{font-size:12px;font-weight:650;color:#647184;text-transform:uppercase;letter-spacing:.05em;padding-top:2px}
.context strong{display:block;font-size:14px;margin-bottom:3px}.context small{font-size:13px;color:#617084;overflow-wrap:anywhere}
.method{padding:26px 24px;display:grid;grid-template-columns:minmax(0,1fr) auto;gap:20px;align-items:center}
.method+.method{border-top:1px solid #e6eaf0}.method h2{font-size:17px;letter-spacing:-.015em;margin:0 0 6px;font-weight:670}
.method p{font-size:14px;line-height:1.55;color:#5b6878;margin:0;max-width:510px}
.method form{margin:0}.key-method{align-items:start}.key-form{width:260px;max-width:100%}
label{display:block;font-size:13px;font-weight:650;margin:0 0 8px}
input[type=password]{width:100%;min-width:0;padding:10px 11px;border:1px solid #b8c3d0;border-radius:5px;background:#fff;color:#17212f;outline:none}
input[type=password]:focus{border-color:#1755a5;box-shadow:0 0 0 3px rgba(23,85,165,.14)}
.button{display:inline-flex;align-items:center;justify-content:center;min-height:40px;padding:9px 17px;border-radius:5px;border:1px solid #1755a5;background:#1755a5;color:#fff;font-size:13px;font-weight:650;cursor:pointer;white-space:nowrap}
.button:hover{background:#104783}.button:focus-visible{outline:3px solid #93b7e5;outline-offset:2px}
.key-form .button{margin-top:12px;width:100%}.note{margin:19px 0 0;font-size:12px;line-height:1.6;color:#6c7887}
.done{padding:32px 28px}.done h1{font-size:24px}.done p{color:#596778;line-height:1.6}
@media(max-width:680px){main{padding:32px 18px 48px}.topbar-inner{padding:15px 18px}h1{font-size:28px}.intro{margin-bottom:24px}.method{grid-template-columns:1fr;gap:16px;padding:22px 20px}.method form,.key-form,.button{width:100%;max-width:none}.context{grid-template-columns:1fr;gap:5px;padding:16px 20px}}
@media(max-width:380px){main{padding:27px 14px 38px}.topbar-inner{padding:13px 14px}.method{padding:19px 16px}.context{padding:15px 16px}h1{font-size:25px}}
"""


def _shell(content):
    return ("<!doctype html><html lang='vi'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<title>Đăng nhập SIEM · HPT</title><style>" + STYLE + "</style></head><body>"
            "<header class='topbar'><div class='topbar-inner'><div class='mark' aria-hidden='true'>H</div>"
            "<div class='brand'>HPT SIEM <span>Đăng nhập bảo mật</span></div></div></header>"
            "<main>" + content + "</main></body></html>")


def dashboard(target, mode, nonce):
    siem_id = escape(target.id)
    origin = escape(target.origin)
    safe_nonce = escape(nonce)
    browser = "" if mode != "choose" else f"""
    <section class='method'><div><h2>Tài khoản Kibana</h2>
    <p>Mở cửa sổ riêng để đăng nhập bằng tài khoản hiện có. Bạn nhập mật khẩu và MFA trực tiếp trên trang Kibana.</p></div>
    <form method='post'><input type='hidden' name='nonce' value='{safe_nonce}'>
    <input type='hidden' name='method' value='browser'>
    <button class='button' type='submit'>Mở Kibana</button></form></section>"""
    content = f"""<p class='eyebrow'>Kết nối SIEM</p><h1>Chọn cách đăng nhập</h1>
    <p class='intro'>Chọn phương thức phù hợp với quyền truy cập của bạn.</p>
    <div class='panel'><div class='context'><span class='context-label'>Đích kết nối</span>
    <div><strong>{siem_id}</strong><small>{origin}</small></div></div>
    {browser}<section class='method key-method'><div><h2>API key</h2>
    <p>Dùng API key đã được cấp quyền đọc. Khóa chỉ được gửi tới tiến trình cục bộ để lưu trong kho thông tin xác thực của hệ điều hành.</p></div>
    <form class='key-form' method='post'><input type='hidden' name='nonce' value='{safe_nonce}'>
    <input type='hidden' name='method' value='api-key'><label for='api-key'>API key</label>
    <input id='api-key' name='key' type='password' autocomplete='off' spellcheck='false' required>
    <button class='button' type='submit'>Kết nối bằng API key</button></form></section></div>
    <p class='note'>Trang này chỉ chạy trên máy của bạn và sẽ đóng sau khi chọn xong. Không chia sẻ API key qua chat.</p>"""
    return _shell(content)


def submitted():
    return _shell("<div class='panel done'><h1>Đã nhận lựa chọn</h1>"
                  "<p>Cửa sổ này sẽ tự đóng. Quay lại công cụ để xem trạng thái kết nối.</p></div>")


def elastic_dashboard(target, method, nonce):
    label = "API key Elasticsearch" if method == "elastic-api-key" else "Bearer token Elasticsearch"
    safe_nonce = escape(nonce)
    content = f"""<p class='eyebrow'>Kết nối Elasticsearch</p><h1>Nhập {label}</h1>
    <p class='intro'>Credential chỉ được gửi tới tiến trình cục bộ để kiểm tra quyền đọc endpoint đã đăng ký.</p>
    <div class='panel'><div class='context'><span class='context-label'>Endpoint</span>
    <div><strong>{escape(target.id)}</strong><small>{escape(target.origin)}</small></div></div>
    <section class='method key-method'><div><h2>{label}</h2>
    <p>Tool không lưu mật khẩu hoặc token trong chat. Phiên được mã hóa bằng khóa trong kho thông tin xác thực của hệ điều hành.</p></div>
    <form class='key-form' method='post'><input type='hidden' name='nonce' value='{safe_nonce}'>
    <input type='hidden' name='method' value='{method}'><label for='api-key'>{label}</label>
    <input id='api-key' name='key' type='password' autocomplete='off' spellcheck='false' required>
    <button class='button' type='submit'>Kiểm tra quyền đọc</button></form></section></div>"""
    return _shell(content)
