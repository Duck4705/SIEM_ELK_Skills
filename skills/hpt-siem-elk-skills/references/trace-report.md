# Mẫu báo cáo trace chi tiết alert

Đọc tài liệu này khi người dùng yêu cầu **trace chi tiết**, điều tra alert theo dòng sự kiện hoặc báo cáo để analyst tự kiểm chứng. Đây là cấu trúc đầu ra; thay mọi chỗ `<...>` bằng bằng chứng đã xác minh và bỏ mục không áp dụng. Không đưa JSON tham số MCP vào phần truy vấn dành cho analyst.

## Quy tắc trình bày

- Đầu báo cáo ghi alert, severity/status, SIEM, space ID, thời điểm kèm múi giờ và đối tượng chính. Nếu người dùng không nói rõ loại, lấy alert thường, loại building block.
- Đặt **timeline tóm tắt** trước **bằng chứng chi tiết**. Mỗi dòng timeline nêu sự kiện xảy ra, thời gian và giá trị field quyết định như host, user, process, IP, port, file/hash, count hoặc status. Giữ các chi tiết này trong timeline; phần sau chứng minh và mở rộng chúng.
- Mỗi mục bằng chứng có tiêu đề `thời điểm — sự kiện`, log hoặc alert cụ thể, bảng field quan trọng và truy vấn **dán trực tiếp vào Discover hoặc Security → Alerts**. Ghi data view/index cần chọn và ngôn ngữ truy vấn.
- Đưa giới hạn `@timestamp` **vào chính biểu thức truy vấn** bằng khoảng nửa mở `>= start` và `< end` với ISO 8601 có múi giờ. Analyst có thể vẫn cần mở rộng time picker của Kibana nếu nó đang hẹp hơn khoảng trong query; câu query không tự thay đổi time picker.
- Với lọc log nhanh dùng KQL nếu data view và SIEM hỗ trợ. Với thống kê hoặc nhóm dùng ES|QL nếu đường truy vấn và phiên bản SIEM hỗ trợ. Nếu cần DSL hoặc ngôn ngữ khác, ghi rõ nơi chạy và cú pháp thật. Không viết ES|QL chỉ vì muốn thống kê khi deployment không hỗ trợ.
- Query dành cho analyst **không mặc định thêm `data_stream.namespace`**. Ghi namespace đã xác minh trong phần bằng chứng; chỉ thêm bộ lọc namespace vào query khi index/data view bao trùm nhiều nguồn và cần tránh lẫn dữ liệu, hoặc người dùng yêu cầu. Không suy namespace từ tên space.
- Với hoạt động lặp, nêu tổng, số đối tượng khác nhau và dòng tiêu biểu theo thứ tự; liệt kê đầy đủ cổng/IP/file/hash khi số lượng vừa phải. Nếu nhiều, nêu phân bố và cách lấy toàn bộ. Với threshold rule, giải thích cửa sổ, cách nhóm và đối chiếu count; `original_time` không đại diện cho cả cửa sổ.
- Phân biệt hành vi được log chứng minh với tính hợp lệ hoặc tác động an ninh. `connection_attempted` và `event.outcome: unknown` không chứng minh kết nối thành công. Chỉ gọi hit là đầu/cuối nếu đã xác minh thứ tự và độ phủ. Báo `total.relation`, `isPartial` hoặc shard failure khi ảnh hưởng kết luận.

## Mẫu đầu ra

# Báo cáo điều tra alert

**Alert:** `<tên>` · **<severity> / <workflow status>**  
**SIEM / space:** `<siem_id>` / `<space_id>`  
**Thời điểm alert:** `<ngày giờ, múi giờ>`  
**Đối tượng:** `<host/user/process hoặc source → destination>`  
**Đánh giá sơ bộ:** `<hành vi xác nhận; tính hợp lệ còn cần kiểm tra>`

## Timeline tóm tắt

| Thời điểm | Sự kiện và bằng chứng chính |
| --- | --- |
| **<t1>** | `<host>` ghi `event.action=<...>` của `<process/user>`; `process.command_line=<...>` hoặc field tương đương. |
| **<t2–t3>** | `<count>` sự kiện từ `<source>` tới `<destination>`; nêu cổng/file/hash hay đối tượng cụ thể. |
| **<t4>** | Dòng đại diện tại `<timestamp>` với các field liên kết; nêu khi lặp lại so với trước. |
| **<t5>** | SIEM tạo alert; `threshold_result.count=<...>`, `original_time=<...>`, space/status. |

## Bằng chứng chi tiết và truy vấn kiểm chứng

### <t1> — <sự kiện gốc hoặc tiến trình được chạy>

<Một đến hai câu: log nào, điều gì xảy ra, liên hệ với alert ra sao.>

| Field | Giá trị trong log |
| --- | --- |
| `<field>` | `<giá trị>` |

**Discover:** chọn data view bao phủ `<index thực tế>`. **KQL** để lọc bản ghi gốc:

```kql
@timestamp >= "<start ISO 8601>" AND @timestamp < "<end ISO 8601>" AND <field 1>: "<giá trị>" AND <field 2>: "<giá trị>"
```

### <t2–t3> — <chuỗi sự kiện kích hoạt rule>

<Tổng sự kiện, khoảng thời gian, đầu/cuối nếu đã kiểm tra, field chung và số đối tượng khác nhau.>

| Thời điểm | <IP/port/file/đối tượng> | Điều quan sát được |
| --- | --- | --- |
| <timestamp> | <giá trị> | <event.action/outcome và mối liên kết> |

<Danh sách đầy đủ cổng/IP/file/hash quan trọng nếu phù hợp.>

**Discover:** chọn data view bao phủ `<index thực tế>`. **KQL** để đọc các dòng:

```kql
@timestamp >= "<start ISO 8601>" AND @timestamp < "<end ISO 8601>" AND <source field>: "<giá trị>" AND <destination field>: "<giá trị>" AND <event field>: "<giá trị>"
```

Nếu cần **đếm hoặc nhóm** và SIEM đã xác minh hỗ trợ ES|QL, thêm câu ES|QL tương ứng, với cùng nguồn, điều kiện và khoảng thời gian. Ví dụ cú pháp cần điều chỉnh theo field mapping thật:

```esql
FROM <index thực tế>
| WHERE @timestamp >= TO_DATETIME("<start ISO 8601>") AND @timestamp < TO_DATETIME("<end ISO 8601>")
| WHERE <field> == "<giá trị>"
| STATS events = COUNT(*) BY <group field>
| SORT events DESC
```

### <t4> — <dòng tiêu biểu hoặc mẫu lặp>

<Thời điểm, giá trị cụ thể, lý do dòng này quan trọng; nếu là tập lớn, chỉ cách lấy đủ.>

**Discover:** chọn data view bao phủ `<index thực tế>`. **KQL** với thời gian và field cần soi:

```kql
@timestamp >= "<start ISO 8601>" AND @timestamp < "<end ISO 8601>" AND <identity field>: "<giá trị>" AND <port/file/hash field>: <giá trị>
```

### <t5> — SIEM tạo alert

<Rule type, điều kiện/cửa sổ, count và field nối với log nguồn.>

**Security → Alerts:** **KQL** để tìm alert nếu thanh lọc hỗ trợ các field này:

```kql
@timestamp >= "<start ISO 8601>" AND @timestamp < "<end ISO 8601>" AND kibana.alert.rule.name: "<tên rule>" AND <identity field>: "<giá trị>"
```

## Đối chiếu mẫu trước đó

<Nếu có: thời gian, count, tập giá trị, khác biệt và query đã dùng. Nếu chưa có, ghi rõ phạm vi đã kiểm tra.>

## Nhận định và hành động tiếp theo

**Xác nhận từ log:** <hành vi đã được chứng minh>.  
**Đánh giá an ninh:** <true/false/chưa xác định, với mức chắc chắn và lý do>.  
**Cần xác minh:** <chủ hệ thống, cấu hình hoặc nguồn bổ sung cụ thể>.  
**Giới hạn:** <field thiếu, outcome unknown, partial result, quyền hoặc độ phủ>.

Giữ timeline đủ ngắn để đọc nhanh nhưng không làm mất field quan trọng. Phần chi tiết phải cho phép analyst tái lập từng kết luận bằng dữ liệu và truy vấn tương ứng.
