# Dùng tool SIEM

Gọi các tool của MCP server `siem` trực tiếp với đối tượng JSON. Ví dụ dưới đây dùng SIEM mẫu `demo`, space mẫu `soc` và namespace mẫu `prod`. Thay các giá trị này bằng phạm vi đã xác nhận của yêu cầu hiện tại.

## Chọn tool

| Việc cần làm | Tool và tham số chính |
| --- | --- |
| Tìm SIEM đã đăng ký | `list_siems` với `{}`. Dùng ID trả về làm `siem`. |
| Đăng ký URL người dùng cung cấp | `register_siem` với `siem` và `url`. Dùng `allow_http: true` nếu người dùng chấp nhận HTTP. |
| Kiểm tra Kibana có phản hồi | `health` với `siem`. |
| Kiểm tra phiên đã lưu | `status` với `siem` và `space` cần dùng. |
| Đăng nhập khi phiên chưa dùng được | `login` với `siem` và `space`. Mặc định mở dashboard trong cửa sổ riêng để người dùng chọn browser hoặc API key. |
| Xóa phiên cục bộ theo yêu cầu | `logout` với `siem`. Kiểm tra `localSessionRemoved` trong kết quả. |
| Xác định space ID | `list_spaces` với `siem`. Dùng `limit` và `offset` khi cần thêm trang. |
| Tìm data view và index pattern | `list_data_views` với `siem`, `space` và tùy chọn `limit`, `offset`. |
| Tìm data stream | `list_data_streams` với cùng phạm vi. Nếu trả `403`, dùng data view đã xác minh để tìm nguồn. |
| Kiểm tra đường REST và quyền đọc | `check_query` với `siem`, `space` và `index` hoặc `data_view_id`. Kết quả chưa xác nhận Discover. |
| Kiểm tra Elasticsearch trực tiếp | `check_elasticsearch` kiểm tra endpoint; `register_elasticsearch` gắn URL riêng, `login_elasticsearch` xác minh key/token qua form; `logout_elasticsearch` xóa riêng credential trực tiếp. `check_query` với `index` xác minh quyền đọc. |
| Tìm hoặc thống kê log | `query` với `siem`, `space`, nguồn và biểu thức `query`. |
| Đọc alert | `check_alerts` mặc định lấy alert thường. Dùng `rule_name`, `host_name`, `alert_id`, `severity`, `workflow_status` để lọc phía server. `include_building_block: true` lấy thêm alert phụ. |
| Chi tiết alert | `alert_detail` với `alert_id`; chọn thêm `source` nếu cần field khác. Đầu ra bị giới hạn kích thước; lấy thêm field theo đợt khi cần. |
| Thống kê alert | `alert_statistics` với `group_by` gồm `severity`, `status`, `rule`, `host`, `source_ip`, `timeline`; mặc định loại building block. So `total.relation`, `isPartial` và cùng bộ lọc với UI. |
| Tìm hoặc liệt kê rule | `list_rules` với `siem`, `space`, `search`, `severity`, `enabled`; dùng `page` và `limit` khi cần phân trang. Severity được lọc cục bộ trên tối đa 1.000 rule vì API không công bố filter này. Đọc `totalRelation` và `coverageRestricted`. |
| Đọc một rule | `get_rule` với `siem`, `space` và đúng một trong `id` hoặc `rule_id`. Thêm `include_query: true` nếu cần biểu thức rule. `threat` chứa MITRE mapping nếu rule có. |

Ví dụ điều tra một rule bị noise chỉ bằng tham số MCP:

```json
{"siem":"demo","space":"soc","rule_name":"Unusual Command Execution from Web Server Parent","host_name":"example-host","last_minutes":180,"limit":5,"fields":["@timestamp","host.name","kibana.alert.rule.uuid","process.command_line","process.parent.executable"]}
```

Gọi `check_alerts` với đối tượng trên. `data.total` là số alert thường khớp rule và host; kiểm tra `total.relation` và `isPartial`. Gọi `get_rule` với UUID trong alert để lấy toàn bộ query (tối đa 16 KB), rồi dùng `query` đọc log gốc theo index của rule. Không cần viết script hay phân trang toàn bộ rule để tìm tên.

Ví dụ lấy 10 alert High hoặc Critical còn Open trong 24 giờ trên Kibana REST (không dùng Elasticsearch trực tiếp):

```json
{"siem":"demo","space":"soc","last_minutes":1440,"limit":10,"severity":["high","critical"],"workflow_status":["open"],"include_building_block":false,"backend":"api","api":"detection-engine"}
```

Gọi `check_alerts` với các tham số đó. Mốc trong phản hồi là ISO 8601; khi báo cáo, đổi sang `Asia/Ho_Chi_Minh` (UTC+7), giữ nguyên mốc gốc để đối chiếu. Để so số lượng trên UI với cùng bộ lọc, gọi `alert_statistics`:

```json
{"siem":"demo","space":"soc","last_minutes":1440,"severity":["high","critical"],"workflow_status":["open"],"include_building_block":false,"group_by":["severity","rule","host","source_ip","timeline"],"api":"detection-engine"}
```

`alert_statistics` trả tối đa 10 bucket cho mỗi nhóm và tối đa 48 mốc timeline; `total` là tổng trong khoảng thời gian, không phải tổng các bucket đang hiển thị. API Detection Engine có thể không hỗ trợ aggregation trên một số phiên bản. Khi đó tool trả lỗi rõ ràng; không suy diễn thống kê từ 10 alert đầu tiên. `alert_detail` mặc định chọn 16 field quan trọng và chặn dữ liệu nhạy cảm. Để xem thêm field, gọi lại với `source` tối đa 20 tên field. Kết quả không phải bản sao toàn bộ `_source`.

Nếu Console Proxy trả đúng lỗi cấu hình đã nhận diện, transport tự thử lại một lần với `x-elastic-internal-origin: kibana` trên cùng yêu cầu đọc đã duyệt. Kiểm tra `consoleInternalOriginUsed` trong kết quả `query` hoặc `check_query`. Không cần tự viết script hay truyền header từ agent. Lượt retry không chứng minh quyền đọc mọi index; vẫn xem `shards`, `isPartial` và nguồn đã chọn.

## Elasticsearch trực tiếp (chỉ CLI cũ; không có trong MCP hiện hành)

`login({"siem":"demo","method":"api-key"})` nhận key qua form cục bộ, xác minh Kibana, rồi thử Elasticsearch trên **cùng host, cổng 9200**. Kết quả login chứa `elasticsearch.authenticated`; `status` cũng cho biết credential trực tiếp đã gắn. Với login browser, tool không có key Elasticsearch và không gửi cookie Kibana sang cổng 9200. Gọi `check_query({"siem":"demo","index":"logs-web-prod*"})` và xem `directElasticsearch.indexRead: "verified"` trước khi kết luận index đó đọc được. Nếu Elasticsearch dùng host/cổng riêng hoặc key khác, dùng `register_elasticsearch`, `login_elasticsearch` và `check_elasticsearch` qua MCP; credential nhập trong form cục bộ.

`query` với `backend: "elasticsearch"`, `index` và `language: "dsl"`, `"lucene"` hoặc `"esql"` gọi Elasticsearch trực tiếp. Ví dụ DSL:

```json
{"siem":"demo","space":"soc","backend":"elasticsearch","index":"logs-web-prod*","language":"dsl","last_minutes":15,"limit":5,"fields":["@timestamp","source.ip"],"query":{"query":{"term":{"source.ip":"198.51.100.24"}}}}
```

Trong MCP, `query` mặc định dùng `backend: "auto"`: thử Kibana REST trước, rồi Discover trong Playwright headless nếu REST bị chặn và ngôn ngữ phù hợp. Không có cửa sổ browser hiển thị khi search. Dùng `backend: "api"` để chỉ dùng REST, hoặc `backend: "discover"` để chọn Discover headless. MCP không gọi Elasticsearch URL trực tiếp. Luôn kiểm tra `adapter`, `total.relation`, `isPartial` và shard failures; Discover có thể timeout hoặc trả kết quả lấy mẫu.

## Hai cách đăng nhập

`login` mặc định dùng `method: "choose"`, mở dashboard cục bộ trên `127.0.0.1` trong một cửa sổ Edge/Chrome/Chromium riêng do tool tạo. Người dùng chọn **Tài khoản Kibana** để đăng nhập và hoàn tất MFA, hoặc **API key** để dán encoded key vào form. Agent chỉ truyền `siem`, `space` và tùy chọn `method`; không nhận key qua chat hoặc tham số tool. Dùng `method: "browser"` để mở thẳng trang Kibana, hoặc `method: "api-key"` để mở thẳng form key.

Ví dụ gọi tool: `login({"siem":"demo","space":"soc","method":"choose"})`. Đợi kết quả đăng nhập rồi gọi `status({"siem":"demo","space":"soc"})` từ một lời gọi tool riêng. Nếu `login` mà agent thấy không có tham số `method`, MCP server trong chat đang giữ schema cũ: nạp lại MCP trong cấu hình của agent và mở chat mới. Trong lúc chờ nạp lại, dùng CLI `siem login --siem demo --space soc`; không viết script đăng nhập riêng.

Sau khi xác thực, `status` trả `authMethod`. API key chỉ dùng trên các Kibana API được tool cho phép; quyền của key và khả năng của từng route vẫn quyết định kết quả. Khi Console hoặc Agent Builder bị chặn, đăng nhập bằng API key không tự mở quyền tìm log REST. Discover cần cookie browser còn hiệu lực; nếu tool trả `browser_login_required`, gọi `login` với `method: "browser"`. Hai loại credential có thể cùng được giữ trong kho phiên mã hóa của SIEM và lần đăng nhập mới chọn loại dùng cho API. `logout` xóa cả hai khỏi kho cục bộ.

## Lỗi chứng chỉ khi đăng nhập

Khi `health` hoặc `login` trả `tls_error`, dùng URL có chứng chỉ hợp lệ hoặc CA nội bộ đã được phê duyệt nếu có. Nếu người dùng chấp thuận bỏ xác minh cho đúng SIEM HTTPS, gọi `list_siems` lấy thông tin đăng ký rồi gọi lại `register_siem` với cùng ID, URL, base path và context.

```json
{"siem":"demo","url":"https://kibana.example.org/s/soc/app/home","context":"default","skip_tls_verify":true}
```

Sau khi đăng ký, dùng `health` để kiểm tra kết nối. Nếu `status` báo cần đăng nhập, gọi `login` với `siem` và `space`, rồi dùng `status` để xác nhận phiên sau khi cửa sổ đăng nhập đóng. Ngoại lệ được lưu cho đăng ký đó và cũng áp dụng cho các truy vấn sau. Gọi lại `register_siem` với `skip_tls_verify: false` để bật lại xác minh. Lỗi giao thức TLS hoặc yêu cầu chứng chỉ máy khách vẫn cần được xử lý ở kết nối.

## Query log theo đúng nguồn

1. Chọn `space` bằng ID. Nếu người dùng chỉ nêu tên data view, tra `list_data_views` và dùng `data_view_id` hoặc index pattern thực tế.
2. Với nguồn dùng chung, xác minh field và giá trị namespace rồi đưa điều kiện vào `query`. Ví dụ, chọn đúng data view nhưng thiếu điều kiện namespace vẫn có thể trả thêm log từ nguồn khác.
3. Chọn thời gian, `limit` và các `fields` cần đọc. Mặc định `query` dùng 5 phút và tối đa 5 kết quả. Dùng `start` và `end` theo ISO 8601 có múi giờ để tái lập truy vấn.

**KQL để lọc nhanh.** Truyền trực tiếp biểu thức vào `query`.

```json
{
  "siem": "demo",
  "space": "soc",
  "index": "logs-nginx.access-prod",
  "query": "data_stream.namespace: \"prod\" AND destination.port: 443",
  "last_minutes": 5,
  "limit": 3,
  "fields": ["@timestamp", "data_stream.namespace", "source.ip", "destination.port"]
}
```

**ES|QL để đếm hoặc nhóm.** Với `intent: "stats"`, tool thêm nguồn `FROM` và khoảng thời gian. Truyền các bước xử lý sau `FROM` và chọn cột đầu ra. Đặt bộ lọc namespace trước `STATS`.

```json
{
  "siem": "demo",
  "space": "soc",
  "index": "logs-nginx.access-prod",
  "intent": "stats",
  "query": "WHERE data_stream.namespace == \"prod\" | STATS events = COUNT(*) BY destination.port | SORT events DESC",
  "fields": ["destination.port", "events"],
  "last_minutes": 15,
  "limit": 5
}
```

**Search DSL hoặc Lucene theo yêu cầu.** Với Search DSL, gửi đối tượng như `{"query":{"term":{"data_stream.namespace":"prod"}}}` làm giá trị của tham số `query`, có thể thêm các điều kiện khác bằng `bool.filter`. Với Lucene, đặt `language: "lucene"` và gửi biểu thức dạng chuỗi.

## Đọc alert và truy vết log gốc

Mặc định, yêu cầu "alert", "alert gần nhất" hay "tổng alert" có nghĩa là **alert thường**, không gồm building block. Gọi `check_alerts` trực tiếp; tool loại building block phía server. Đặt `limit: 5` cho năm alert mới nhất và truyền `rule_name`, `host_name`, `severity`, `workflow_status` khi cần. Đặt `include_building_block: true` nếu người dùng yêu cầu cả alert phụ. Với điều kiện Search DSL phức tạp hơn, dùng `query` trên alias alert của space đã xác minh.

Ví dụ sau lấy năm alert thường mới nhất trong 30 phút:

```json
{
  "siem": "demo",
  "space": "soc",
  "last_minutes": 30,
  "limit": 5,
  "fields": [
    "@timestamp", "kibana.space_ids", "kibana.alert.rule.name",
    "kibana.alert.severity", "kibana.alert.workflow_status",
    "kibana.alert.original_time", "kibana.alert.ancestors.id",
    "kibana.alert.ancestors.index", "kibana.alert.original_data_stream.namespace",
    "source.ip", "destination.ip", "host.name"
  ]
}
```

1. Đối chiếu `kibana.space_ids` với yêu cầu. Nếu trường vắng, kiểm tra index alert. Khi cần đọc lại đúng alert, truyền `alert_id` và khoảng thời gian chứa alert đó.
2. Truy vết bằng `query` trên nguồn log đã xác minh. Ưu tiên ID/index gốc trong `kibana.alert.ancestors.*` và `kibana.alert.original_time` nếu phù hợp với loại rule. Khi thiếu ID nguồn, lọc theo host, IP hoặc định danh tiến trình trong cửa sổ hẹp. Giữ điều kiện namespace khi nguồn dùng chung.
3. Nêu rõ bằng chứng nối trực tiếp với sự kiện gốc và các log chỉ trùng ngữ cảnh. Nếu alert thiếu namespace gốc, đối chiếu log nguồn trước khi gán. Tổng từ `check_alerts` là tổng theo space và các bộ lọc mà tool hỗ trợ. Muốn đếm riêng namespace, chỉ dùng `query` trên alias alert riêng của space khi đã xác minh quyền đọc, field và độ phủ.

Khi bàn giao một trace chi tiết cho analyst, dùng [mẫu báo cáo trace](trace-report.md) để trình bày timeline, field bằng chứng và truy vấn KQL hoặc ES|QL nhập thủ công trong Discover.

## Xác minh namespace của alert

1. Chọn **space ID** của Kibana và alias alert đúng space; kiểm tra `kibana.space_ids`. Space quyết định phạm vi alert/rule, không quyết định namespace log. Kể cả space `default`, log gốc có thể thuộc namespace khác. Không đổi `space` theo giá trị namespace.
2. Đọc `kibana.alert.original_data_stream.namespace`, `data_stream.namespace`, `kibana.alert.ancestors.index`, `kibana.alert.ancestors.id`, `event.id` và `kibana.alert.original_time` khi chúng có mặt. Các field này là manh mối, không tự chứng minh mọi sự kiện góp phần vào alert thuộc một namespace.
3. Đọc rule bằng `get_rule` để biết `index`, loại rule và cách nhóm. Với alert chuyển tiếp từ nguồn ngoài, dùng `event.id` hoặc ancestor để tìm bản ghi nguồn; xác nhận `_index`, `data_stream.dataset` và `data_stream.namespace` **trên bản ghi nguồn**. Với threshold rule, kiểm tra nhóm và các log khớp trong cửa sổ rule. Nếu không nhóm theo namespace, các sự kiện góp phần có thể trải qua nhiều namespace; không gán một namespace cho cả alert khi chưa kiểm chứng.
4. Khi tra log gốc, chọn index/dataset hẹp và thêm bộ lọc `data_stream.namespace` với **giá trị đã xác minh** vào `query`. Nếu namespace không có trên dữ liệu, dùng field phân vùng hoặc index riêng đã xác minh. Giữ bộ lọc này khi đổi KQL, ES|QL, DSL hoặc backend. Không áp `data_stream.namespace` của log gốc lên alias alert khi field đó không tồn tại hoặc mang nghĩa khác trên alert.
5. Khi người dùng hỏi alert của một namespace, chỉ báo tổng hoặc "mới nhất" cho namespace đó nếu bộ lọc phía server trên alias alert đã được xác minh bao phủ đúng các alert cần xét. `fields` của `check_alerts` chỉ chọn đầu ra, không lọc `total`. Nếu chưa xác minh được độ phủ, báo rõ số alert đã kiểm tra và phần chưa xác định; không xem các alert thiếu field namespace là không thuộc namespace đó.

## Đối chiếu số alert với Kibana

`check_alerts` mặc định loại building block phía server. `fields` chỉ chọn trường trả về. Đặt `include_building_block: true` và thêm `kibana.alert.building_block_type` vào `fields` để xem cả alert phụ. `data.total` phản ánh chính các bộ lọc đã truyền; kiểm tra `total.relation` và `isPartial`.

1. Xác nhận Kibana đang hiển thị space nào, khoảng thời gian nào và theo múi giờ nào. Với **Today**, dùng `start` từ 00:00 và `end` tại thời điểm đối chiếu, có múi giờ rõ ràng. Dùng `workflow_status: ["open"]` với `check_alerts` khi UI lọc **Status = open**. Giữ các bộ lọc khác của UI nếu có.
2. Nếu UI ẩn building block, dùng `query` với Search DSL trên **alias alert cụ thể của đúng space** khi đã xác minh đường Console và quyền đọc alias. Thêm `must_not` với `exists` trên `kibana.alert.building_block_type`. Dùng `data.total` để đối chiếu, với `total.relation: "eq"` và `isPartial: false`. `limit: 1` chỉ giới hạn số dòng trả về.
3. Nếu Console chưa dùng được, dùng `check_alerts` để đọc các lô theo cùng phạm vi. Nếu phân trang lặp lại kết quả, chia thành các khoảng thời gian liền kề. Khử trùng theo `_index` và `_id`, rồi đếm các bản ghi không có field building block. Chỉ báo tổng theo UI khi đã xác minh đọc đủ và có thể phân loại bản ghi. Nếu chỉ đọc được mẫu, báo phạm vi đã đọc và số liệu của mẫu.

Ví dụ JSON cho `query` khi đối chiếu **alert đang mở, ẩn building block** trong một space mẫu.

```json
{
  "siem": "demo",
  "space": "soc",
  "index": ".alerts-security.alerts-soc",
  "backend": "api",
  "api": "console",
  "language": "dsl",
  "start": "2026-01-15T00:00:00+07:00",
  "end": "2026-01-15T10:00:00+07:00",
  "limit": 1,
  "fields": ["@timestamp", "kibana.space_ids"],
  "query": {
    "query": {
      "bool": {
        "filter": [{"term": {"kibana.alert.workflow_status": "open"}}],
        "must_not": [{"exists": {"field": "kibana.alert.building_block_type"}}]
      }
    }
  }
}
```

Nếu UI bật hiển thị building block, bỏ điều kiện `must_not` để đối chiếu cùng phạm vi.

## Đọc kết quả và xử lý lỗi

- Dùng `data.adapter` để biết đường thực tế. `auto` ưu tiên REST và có thể dùng Discover cho truy vấn tương thích. Dùng `backend: "api"` nếu yêu cầu chỉ dùng REST. Với Discover, ưu tiên `fields` để chọn đầu ra. Search DSL, `source` và `offset` dùng REST.
- `total.relation: "eq"` cho tổng chính xác trong phạm vi đã tìm nếu kết quả đầy đủ. `gte` cho cận dưới. Kiểm tra `isPartial`, shard lỗi, giới hạn kết quả và phạm vi đã tìm trước khi kết luận.
- Khi gặp `login_required`, hướng người dùng đăng nhập qua `login`. Với `permission_denied`, báo space, nguồn và đường bị từ chối. Với `timeout` hoặc `network_unreachable`, kiểm tra kết nối. Kết luận không tìm thấy dữ liệu cần một truy vấn thành công ở đúng nguồn.
- Nếu MCP chưa nạp, dùng CLI `siem`. Các lệnh thường dùng là `list-siems`, `list-spaces`, `list-data-views`, `query` và `list-alerts`. Dùng `siem <lệnh> --help` để xem tham số. `--backend auto` ưu tiên Elasticsearch trực tiếp cho truy vấn phù hợp khi credential đã gắn; sau đó dùng Kibana REST và Discover nếu cần.
