# Nạp dữ liệu vào Splunk

Chạy trên Splunk Enterprise (Splunk Web). Chọn múi giờ tài khoản là `GMT+07:00` trước khi upload để xem bản xem trước dễ hơn.

## 1. Tạo index
Settings → Indexes → New Index, tên `bf_lab`.

## 2. Upload ba file JSON Lines
Áp dụng cho `windows_security.jsonl`, `sysmon_JUMP01.jsonl`, `rdp_JUMP01.jsonl`:
1. Settings → Add Data → Upload → chọn file → Next.
2. Source type: `_json`.
3. Timestamp: Extraction `Advanced`, Timestamp format `%Y-%m-%dT%H:%M:%S.%3N%Z`, Timestamp fields `TimeCreated`.
4. Kiểm tra bản xem trước: `_time` phải khớp `TimeCreated` sau khi đổi múi giờ. Ví dụ `11:00Z` là 18:00 giờ Việt Nam.
5. Save As, đặt tên `bf_json`. Với hai file còn lại, chọn thẳng source type `bf_json`.
6. Input Settings: Host là constant value `bf-lab`, Index là `bf_lab`. Review rồi Submit.

## 3. Upload file CSV
`firewall_edge.csv`: source type `csv`, Timestamp Extraction `Advanced`, format `%Y-%m-%dT%H:%M:%S%:z`, Timestamp fields `timestamp`, Save As `bf_csv`. Các cột `src_ip`, `dst_port`, `action` phải tách riêng.

## 4. Kiểm tra
```spl
index=bf_lab
| stats count min(_time) as first max(_time) as last by source
| convert ctime(first) ctime(last)
```
Kỳ vọng: 1759, 66, 9 và 246 event. Event đầu tiên khoảng 18:00 ngày 30/11, event cuối khoảng 07:02 ngày 01/12 (UTC+7). Một event đăng xuất (4634) của phiên bắt đầu trước 07:00 nằm sau mốc 07:00, đó là bình thường.

## Lỗi thường gặp
| Hiện tượng | Cách xử lý |
|---|---|
| Không ra event | Chọn All time và đúng `index=bf_lab` |
| `_time` là giờ upload | Sai Timestamp format hoặc Timestamp fields |
| Lệch đúng 7 tiếng | Kiểm tra múi giờ trong Preferences và `%Z` (JSON) hoặc `%:z` (CSV) |
| Số event gấp đôi | Một file bị upload hai lần |

Muốn nạp lại: xóa index `bf_lab` (xóa toàn bộ dữ liệu trong index đó), tạo lại rồi upload từ đầu.
