# CLI dự phòng

Dùng CLI `siem` khi host chưa kết nối MCP hoặc khi người dùng làm việc trực tiếp trong terminal. Các lệnh dưới đây gọi cùng chức năng và dùng cùng phiên với tool MCP.

Môi trường đã cài `.[mcp,login]` có sẵn CLI. Nếu chỉ cần CLI và đăng nhập, cài `python -m pip install '.[login]'`. Có thể dùng `./.venv/Scripts/siem.exe` trong Windows PowerShell khi venv chưa được kích hoạt. Xem tham số bằng `siem <lệnh> --help`.

| MCP tool | Lệnh CLI |
| --- | --- |
| `list_siems` | `siem list-siems` |
| `status` | `siem status --siem demo` |
| `health` | `siem health --siem demo` |
| `register_siem` | `siem register --id demo --url 'https://kibana.example.org/s/security/app/home'` |
| `login` | `siem login --siem demo` mở dashboard chọn cách đăng nhập. Dùng `--method browser` hoặc `--method api-key` để đi thẳng vào một cách. |
| `logout` | `siem logout --siem demo` |
| `list_spaces` | `siem list-spaces --siem demo` |
| `list_data_views` | `siem list-data-views --siem demo` |
| `list_data_streams` | `siem list-data-streams --siem demo` |
| `check_query` | `siem check-query --siem demo --index 'edge-events-*'` |
| `check_alerts` | `siem list-alerts --siem demo --last-minutes 1440 --limit 5` |
| `list_rules` | `siem list-rules --siem demo --page 1 --limit 5` |
| `get_rule` | `siem get-rule --siem demo --rule-id example-rule` |
| `query` | `siem query --siem demo --index 'edge-events-*' --last-minutes 5 --limit 3 --backend auto --expression 'http.response.status_code >= 500'` |

Các lệnh nâng cao **chỉ có trong CLI** cho endpoint hoặc credential Elasticsearch riêng: `elastic-check`, `elastic-register`, `elastic-login`, `elastic-logout`. Login thường tự thử Elasticsearch trên cùng host; xem [quy trình](elasticsearch.md).

Khi người dùng chấp thuận ngoại lệ xác minh chứng chỉ HTTPS, đăng ký lại cùng ID, URL và context với `--skip-tls-verify`. Dùng `--verify-tls` để bật lại.

CLI mặc định ở chế độ REST. Dùng `--backend auto` để ưu tiên Elasticsearch trực tiếp khi đã gắn credential cho truy vấn phù hợp, sau đó Kibana REST rồi Discover; MCP cũng mặc định `auto`. `--backend discover` dùng Discover trực tiếp. Với alert, `--api auto` ưu tiên Detection Engine và hỗ trợ fallback sang Console. Chọn `--api detection-engine` hoặc `--api console` để ghim đường đọc. Dùng `--fields` lặp lại cho trường cần lấy, `--data-view-id` để lấy index pattern và time field, hoặc `--space` để chọn space khác.

Với nguồn đã gắn Elasticsearch trực tiếp, `siem query --backend elasticsearch --index 'logs-web-prod*' --language dsl --dsl-file query.json --last-minutes 15` gọi thẳng `_search`. `--backend auto` ưu tiên đường này cho DSL/Lucene/ES|QL khi đã gắn credential. Xem [cách đăng ký và giới hạn](elasticsearch.md); KQL không chạy trực tiếp trên Elasticsearch trong tool này.

KQL và Lucene nhận biểu thức qua `--expression`. Với ES|QL, đặt `--intent stats` hoặc `--language esql`. Pipeline tùy chỉnh nhận các bước xử lý sau `FROM` và cột đầu ra qua `--fields`. Search DSL nhận JSON qua `--dsl-file`, ví dụ [server-errors.json](../examples/server-errors.json). Nếu đã có đầu vào JSON qua stdin, dùng `--dsl-file -`.

CLI trả JSON trên stdout. Các mã `partial_results` và `no_shards` vẫn trả mã thoát 0 để giữ thông tin độ phủ. Kiểm tra `ok`, `code` và dữ liệu trả về. Thông báo chờ đăng nhập nằm trên stderr. Nếu server MCP chưa hiện trong danh sách tool, câu lệnh CLI có sẵn đủ để kiểm tra phiên và chạy các thao tác được hỗ trợ.
