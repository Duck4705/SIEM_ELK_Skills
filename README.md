# SIEM_ELK_Skills

> **MCP hiện hành:** 16 tool được công bố. `query` ưu tiên Kibana REST, rồi có thể dùng Discover trong Playwright headless khi chọn `backend: "auto"`; nó không mở cửa sổ và không kết nối URL Elasticsearch trực tiếp. `login` vẫn có thể mở browser riêng để người dùng đăng nhập/MFA. Các phần mô tả Elasticsearch trực tiếp bên dưới là tài liệu CLI cũ, không áp dụng cho MCP hiện hành.

Bộ công cụ cho Codex, Claude Code và các agent hỗ trợ MCP để tìm log qua Kibana hoặc Elasticsearch trực tiếp, đọc cảnh báo bảo mật (alert) và tra quy tắc phát hiện (rule) trên Kibana. Bạn có thể yêu cầu agent bằng ngôn ngữ tự nhiên. Agent chọn tool theo chức năng và truyền tham số trực tiếp. Các thao tác điều tra chỉ đọc và dùng quyền của credential đã xác minh.

- [Cài đặt MCP cho Codex và Claude Code](docs/mcp.md)
- [Elasticsearch trực tiếp: kiểm tra cổng, xác thực và query](docs/elasticsearch.md)
- [Quy trình điều tra cho AI](skills/siem-elk-skills/references/tool-workflows.md)
- [CLI dự phòng](docs/cli.md)
- [Kiểm thử trước vận hành](docs/acceptance.md)

`SIEM_ELK_Skills` là tên project. [Skill `siem-elk-skills`](skills/siem-elk-skills/SKILL.md) hướng dẫn agent chọn tool và đọc kết quả. MCP server `siem` trong cấu hình mẫu cung cấp các tool để agent gọi. `login` tự phát hiện đường Elasticsearch trên cùng host sau khi xác thực Kibana; `check_query` xác minh quyền đọc từng index. [Chuẩn Agent Skills](https://agentskills.io/specification).

Nếu nâng cấp từ bản có định danh khác, cài lại skill, cập nhật lệnh khởi chạy MCP và mở phiên agent mới để nạp tên tool mới. Kho phiên cục bộ dùng định danh mới; đăng ký lại SIEM và đăng nhập lại khi danh sách cũ không xuất hiện. Không sao chép tệp phiên hoặc credential sang repository.

## Bắt đầu

1. Trên máy truy cập được Kibana qua VPN hoặc mạng nội bộ, cài Python 3.10+ và chạy `python -m pip install '.[mcp,login]'` trong môi trường ảo của project.
2. Cài thư mục skill và cấu hình MCP theo [hướng dẫn cho agent](docs/mcp.md#cài-đặt). Mở lại phiên và dùng `/mcp` để xác nhận server xuất hiện.
3. Gọi `list_siems`. Nếu SIEM chưa có, gọi `register_siem` với URL được cung cấp. Gọi `status`; nếu cần đăng nhập, `login` mặc định mở cửa sổ riêng với hai lựa chọn: tài khoản Kibana hoặc encoded API key trên trang cục bộ. Sau khi cửa sổ đóng, gọi lại `status` để xác minh. Không đưa key vào chat hay tham số MCP.

Ví dụ, bạn có thể yêu cầu agent “Lấy 5 alert mới nhất của SIEM demo”. Theo mặc định, "alert" là alert thường, không gồm building block. Agent xác minh alias alert và quyền đọc của đúng space, rồi gọi `query` với Search DSL để lọc building block phía server. Ví dụ cho space mẫu `soc`:

```json
{"siem":"demo","space":"soc","index":".alerts-security.alerts-soc","backend":"api","api":"console","language":"dsl","last_minutes":1440,"limit":5,"fields":["@timestamp","kibana.alert.rule.name","kibana.alert.severity","kibana.alert.workflow_status","kibana.space_ids"],"query":{"query":{"bool":{"must_not":[{"exists":{"field":"kibana.alert.building_block_type"}}]}}}}
```

`check_alerts` mặc định lấy alert thường và hỗ trợ lọc theo rule, host, trạng thái, mức độ và thời gian. Đặt `include_building_block: true` khi cần alert phụ. Truy vấn log tùy chỉnh dùng `query` với KQL, ES|QL, Search DSL hoặc Lucene. Nếu chat chưa nạp MCP, cấu hình lại server và mở phiên agent mới; CLI `siem` là đường dự phòng, không cần viết script truy vấn riêng.

## Bảo mật và tương thích

- MCP và CLI dùng chung registry và phiên cục bộ. Khóa mã hóa nằm trong Windows Credential Manager, macOS Keychain hoặc Linux Secret Service. Tool giữ cookie và API key ngoài kết quả. Mã chạy tùy ý dưới cùng tài khoản OS vẫn có thể truy cập kho bí mật hoặc bộ nhớ nếu hệ điều hành cho phép.
- Sau login, tool kiểm tra Elasticsearch cùng host ở cổng 9200. Với API key, nó xác minh key trực tiếp và gắn origin nếu thành công; với browser, nó chỉ kiểm tra kết nối và không gửi cookie Kibana sang Elasticsearch. `check_query` xác minh quyền đọc index cụ thể. Elasticsearch không dùng Kibana space để tách dữ liệu; chọn index và namespace đúng phạm vi.
- Các thao tác từ xa là đọc. `register_siem`, `login` và `logout` thay đổi trạng thái cục bộ. `logout` giữ đăng ký và trả `serverRevoked:false`.
- Với truy vấn log phù hợp và credential đã gắn, MCP ưu tiên Elasticsearch trực tiếp rồi mới thử Kibana REST. `check_alerts` đọc qua Detection Engine rồi thử Console Proxy nếu API đầu không khả dụng. Với đúng lỗi Kibana báo Console Proxy không khả dụng cho client thông thường, transport thử lại một lần cùng yêu cầu đọc với header nội bộ của Kibana; kết quả ghi `consoleInternalOriginUsed`. Discover trong browser riêng là đường dự phòng cho truy vấn tương thích khi REST vẫn bị chặn. Dùng `backend: "api"` nếu cần giới hạn ở REST. [Danh sách endpoint và thứ tự gọi](docs/mcp.md#đường-truy-vấn-và-đầu-ra).
- Tool xác minh TLS theo mặc định. Với CA riêng, cấu hình `SIEM_CA_BUNDLE` và CA của trình duyệt. Nếu người dùng chấp thuận ngoại lệ, `skip_tls_verify: true` chỉ áp dụng cho đăng ký HTTPS đã chọn. Đặt `false` để bật lại xác minh. `allow_http: true` chỉ dùng khi người dùng chấp nhận truy cập HTTP. HTTP truyền cookie hoặc API key mà không mã hóa trên mạng.
- Đã xác minh đăng nhập qua VPN và đọc alert qua Detection Engine trên Kibana 8.14.3, 9.3.1, 9.4.2 và 9.5.6. Quyền đọc alert, dùng Console, Agent Builder và Discover cần kiểm tra theo từng hệ thống. Dùng `check_query` với nguồn cụ thể để kiểm tra các đường REST. SSO, client certificate, forward proxy và schema alert legacy chưa được xác nhận trực tiếp.

## Kiểm thử và giấy phép

```sh
python -m unittest discover -s tests -v
```

Bộ kiểm thử bao gồm gọi MCP qua stdio, tham số và đầu ra, kiểm tra phiên, giới hạn quyền, shard lỗi và điều kiện fallback. Cài extra `mcp` để chạy kiểm thử stdio và extra `login` để chạy các kiểm thử phụ thuộc Playwright.

Giấy phép đề xuất là [MIT](LICENSE). Chủ repository duyệt giấy phép và dòng bản quyền trước khi phát hành.
