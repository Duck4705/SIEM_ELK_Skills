# Elasticsearch trực tiếp

Các tool MCP hiện có tự chọn đường đọc log. `HPT_login` xác minh Kibana, rồi thử Elasticsearch trên **cùng host, cổng 9200** hoặc endpoint đã cấu hình. Không cần chuỗi tool đăng ký/kiểm tra/login riêng trong trường hợp thông thường. Cổng mặc định có thể khác theo cấu hình; Elastic mô tả dải `http.port` mặc định là `9200-9300`. [Networking settings](https://www.elastic.co/docs/reference/elasticsearch/configuration-reference/networking-settings).

## Sau khi login

- **API key:** Người dùng nhập key vào form cục bộ của `HPT_login`. Sau khi Kibana chấp nhận key, tool kiểm tra Elasticsearch. Nếu Elasticsearch cũng chấp nhận, tool gắn key với đúng origin và trả `elasticsearch.authenticated: true`. Bước này chưa chứng minh quyền đọc mọi index.
- **Browser với username/password/MFA:** Tool chỉ kiểm tra Elasticsearch có phản hồi; nó không biết password và không chuyển cookie Kibana sang Elasticsearch. `elasticsearch.authenticated: false` là kết quả bình thường.
- Nếu cổng không phản hồi, chứng chỉ lỗi hoặc key bị từ chối, login Kibana vẫn thành công. Kết quả `elasticsearch.state` ghi mã lỗi ngắn. Không thử đăng nhập lặp vô hạn.

`HPT_status({"siem":"demo"})` hiển thị trạng thái credential Elasticsearch đã gắn. Gọi `HPT_check_query({"siem":"demo","index":"logs-web-prod*"})` và đọc `directElasticsearch.indexRead`: chỉ `verified` mới chứng minh key đọc được index đó. Quyền trên index khác phải kiểm tra riêng. [Search API authorization](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-search).

## Query

`HPT_query` dùng `backend: "auto"` để ưu tiên Elasticsearch trực tiếp nếu đã gắn credential và truy vấn phù hợp, sau đó thử Kibana REST rồi Discover nếu đường trực tiếp không dùng được; có thể chọn `backend: "elasticsearch"` để dùng trực tiếp. Ví dụ:

```json
{"siem":"demo","backend":"elasticsearch","index":"logs-web-prod*","language":"dsl","last_minutes":15,"limit":5,"fields":["@timestamp","source.ip"],"query":{"query":{"term":{"source.ip":"198.51.100.24"}}}}
```

Đường trực tiếp hỗ trợ Search DSL, Lucene và ES|QL qua `POST /<index>/_search` hoặc `POST /_query?format=json`. KQL dùng Kibana/Discover. `data_view_id` chỉ thuộc Kibana; Elasticsearch cần `index`. Đọc `adapter`, `total.relation`, `isPartial`, `shards` và `shardFailures` trong kết quả. [Search API](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-search) · [ES|QL REST API](https://www.elastic.co/docs/reference/query-languages/esql/esql-rest).

Kibana space không hạn chế dữ liệu Elasticsearch trực tiếp. Chọn index và namespace đúng phạm vi. Tool giới hạn 100 hit/hàng mỗi lượt và `offset` trong 10.000 kết quả đầu; chưa có PIT hoặc `search_after`. [Pagination](https://www.elastic.co/docs/reference/elasticsearch/rest-apis/paginate-search-results).

## Trường hợp nâng cao qua CLI

Nếu Elasticsearch dùng host/cổng khác hoặc key/token riêng, người vận hành có thể dùng `hpt-siem elastic-register`, `elastic-login` và `elastic-check`. Các lệnh này không cần thiết trong luồng MCP thông thường; xem [hướng dẫn CLI](cli.md). Credential riêng được nhập bằng form cục bộ. `elastic-logout` xóa riêng liên kết Elasticsearch, còn `HPT_logout` xóa toàn bộ phiên cục bộ của SIEM.

Transport chỉ cho `GET /`, `POST /<index>/_search` và `POST /_query?format=json`; không có raw HTTP hay API ghi. Tool không gửi cookie Kibana sang Elasticsearch, không theo redirect mang credential, và chỉ gắn key với origin đã xác minh. HTTP truyền key không mã hóa trên mạng; chỉ dùng cho SIEM mà người dùng đã cho phép HTTP. Mã tùy ý chạy dưới cùng OS user vẫn có thể tiếp cận credential store; đây không phải broker cách ly agent.

