# Báo cáo điều tra: SOC-2026-1201-017 (RDP brute force và password spraying)

> **Dữ liệu tổng hợp.** Công ty, máy, tài khoản và toàn bộ log trong bài là dữ liệu mô phỏng dùng để luyện tập, không phải sự cố thật. Xem `README.md`.

| Mục | Giá trị |
|---|---|
| Ticket | SOC-2026-1201-017 |
| Alert | AUTH-BF-001 (>= 30 sự kiện 4625 từ một IP trong 5 phút), bắn lúc 2026-12-01 02:15:00 (UTC+7) |
| Khoảng log | 2026-11-30 18:00 đến 2026-12-01 07:00 (UTC+7) |
| Nguồn log | Security (DC01, FS01, JUMP01): 1759 event; Sysmon JUMP01 (EID 1, 11): 66; TerminalServices JUMP01: 9; firewall edge (inbound 3389): 246 |
| Severity đề xuất | **High**, cần escalate |

## 1. Tóm tắt
Alert chỉ phát hiện một đợt brute force ồn từ `198.51.100.77` (227 lần thất bại, không thành công). Đợt này không gây hại, nhưng nếu đóng ticket sau khi block IP thì bỏ sót **sự cố thật**: một đợt password spraying chậm từ `192.0.2.146` đã đoán đúng mật khẩu `dt.nga` (01:47:27). Sau đó tài khoản này được dùng từ `203.0.113.188` để mở phiên RDP tương tác vào `JUMP01` (03:34), trinh sát Active Directory, kết nối tới `Finance$` trên `FS01`, và tạo tác vụ định kỳ giả mạo OneDrive chạy lúc 09:00. Phiên RDP chỉ bị ngắt kết nối, chưa bị đăng xuất, nên vẫn còn trên `JUMP01` ở thời điểm nhận ticket (07:05).

Hai hiện tượng khác trông đáng ngờ nhưng được loại trừ: các phiên RDP của `vd.khoa` (trực on-call) và việc `svc_backup` bị khóa liên tục (sự cố vận hành sau thay đổi mật khẩu).

## 2. Kết luận cho alert
**True Positive, tấn công không thành công trong phạm vi log hiện có.**
- 227 lần 4625 từ `198.51.100.77` trong 02:10:04 đến 02:21:29, 12 tên tài khoản phổ biến (145 lần `0xc0000064` không tìm thấy tài khoản, 82 lần `0xc0000072` tài khoản bị disable).
- Cửa sổ trượt 5 phút cao nhất là 102 lần, vượt xa ngưỡng 30.
- Không có 4624 nào từ IP này hoặc với 12 tên đó, không có 4776 thành công, không có dấu vết trong log RDP. Firewall cho 227 kết nối `allow` dài 1 giây đến `10.10.20.15:3389`. `allow` là quyết định của firewall, không chứng minh kết quả xác thực.

## 3. Timeline (UTC+7)
| Thời gian | Nguồn / Event | Nội dung |
|---|---|---|
| 30/11 19:05:22 đến 19:26:20 | Security 4624 (type 3, 10), 4672; RDP 1149, 21, 23; Sysmon 1 | `vd.khoa` từ `198.51.100.14` (máy `KHOA-LAPTOP`), mở `services.msc`. **Lành tính**: đúng lịch on-call |
| 30/11 21:00:15 | 4624 `svc_backup` từ APP02 | Lần thành công cuối. Change window CHG-1130-02: 21:00 đến 21:30 |
| 30/11 21:30:15 đến 01/12 06:30:31 | 4776, 4625, 4740 | `svc_backup` thất bại và bị khóa trong **19 chu kỳ** mỗi 30 phút, nguồn `10.10.20.30` (APP02). Sự cố vận hành |
| 30/11 23:47:03 đến 00:13:10 | 4625 x2, 4624, 4672, Sysmon 1, RDP | `vd.khoa` gõ sai 2 lần rồi đăng nhập được, chạy `iisreset /status`. **Lành tính** |
| 01/12 00:52:07 đến 02:10:59 | Firewall x14; 4776 và 4625 | **Password spraying** từ `192.0.2.146`, `WorkstationName=DESKTOP-R8K2P1F`: 14 tài khoản, mỗi tài khoản 1 lần, cách nhau 5,5 đến 6,5 phút |
| 01/12 01:47:27 | 4624 type 3, 4634 sau 1 giây | **Đoán đúng mật khẩu `dt.nga`**. Không có RDP 1149 hay 21, tức chưa có phiên desktop |
| 01/12 02:10:04 đến 02:21:29 | 4625 x227, firewall x227 | Đợt ồn từ `198.51.100.77` |
| 01/12 02:15:00 | Alert AUTH-BF-001 | Alert duy nhất bắn trong đêm |
| 01/12 03:34:15 đến 03:34:25 | Firewall; 4776; 4624 (type 3 lúc :17, type 10 lúc :20); RDP 1149, 21; Sysmon 1 (`userinit`, `explorer`) | `dt.nga` vào desktop `JUMP01` từ `203.0.113.188`, `WorkstationName=DESKTOP-R8K2P1F`. Không có 4672 |
| 01/12 03:36:02 đến 03:39:05 | Sysmon 1 | `cmd.exe`, `whoami /groups`, `ipconfig /all`, `nltest /dclist:corp.lab.local`, `net group "Domain Admins" /domain`, `net view \\FS01` |
| 01/12 03:41:12 đến 03:41:53 | 4769, 4624 type 3 (FS01), 5140 | Kết nối từ `10.10.20.15` tới `IPC$` rồi `Finance$` trên FS01. Đăng xuất 03:52:30 |
| 01/12 03:49:36 | Sysmon 11 | `cmd.exe` tạo `C:\Users\dt.nga\AppData\Roaming\Microsoft\OneDrive\odsync.ps1` |
| 01/12 03:50:48 đến 03:50:49 | Sysmon 1; Security 4698 | `schtasks /create /tn "OneDrive Sync Helper" ... -nop -w hidden -ep bypass -File ...odsync.ps1 /sc daily /st 09:00` |
| 01/12 03:57:27 | RDP 24 | Phiên bị ngắt kết nối. Không có RDP 23 và không có 4634 cho phiên type 10 |
| 01/12 06:41:12 đến 06:41:43 | 4625 x2, 4768 | `ht.ha` gõ sai 2 lần từ `10.10.30.24` rồi đăng nhập được. **Lành tính** |

**Liên hệ giữa hai IP:** `192.0.2.146` (dò mật khẩu) và `203.0.113.188` (phiên RDP) cùng dùng `WorkstationName=DESKTOP-R8K2P1F`. Tên máy do phía client tự khai nên đây chỉ là bằng chứng tương đối. Kết hợp với tài khoản chung và khoảng cách thời gian, mức tin cậy là cao nhưng chưa tuyệt đối.

## 4. Phạm vi ảnh hưởng
| Mức | Nội dung |
|---|---|
| **Đã xác nhận** | `dt.nga` bị lộ mật khẩu và bị dùng cho hoạt động không phù hợp (cần xác nhận với chính chủ). `JUMP01`: phiên tương tác, lệnh trinh sát, file `odsync.ps1`, task định kỳ (Sysmon 1 và 4698), phiên 4 còn tồn tại. `FS01`: kết nối `IPC$` và `Finance$` từ `JUMP01` |
| **Bị nhắm mục tiêu, chưa thấy xâm phạm** | 13 tài khoản bị dò: `nv.an`, `tt.binh`, `lq.cuong`, `pm.dung`, `th.long` (disabled), `ht.ha`, `ntm.linh`, `bq.minh`, `ketoan` (không tồn tại), `tv.phuc`, `nt.thao`, `lh.quan`, `vd.khoa` |
| **Chưa đủ log** | Dữ liệu trong `Finance$` có bị đọc hay copy không (không có 5145). Có kênh điều khiển hoặc lấy dữ liệu ra ngoài không. Script và task đã chạy chưa (không có 4104, không có Sysmon EID 3). Máy trạm `10.10.30.28` và `DC01` (chỉ thấy lệnh hỏi về DC, không thấy đăng nhập vào DC). Có phiên nào sau 03:57 không |
| **Sự cố vận hành riêng** | `svc_backup`: backup nhiều khả năng lỗi khoảng 9 giờ, cần IT xác nhận |

**Về 15,7 MB trong firewall:** `bytes_to_src` là lượng byte đi từ server về máy khách, chủ yếu là luồng hình ảnh RDP. Phiên đáng ngờ có tốc độ khoảng 11.301 B/s, thấp hơn hai phiên on-call hợp lệ (khoảng 14.938 và 14.647 B/s). Mẫu so sánh chỉ có hai phiên, nên đây là baseline thô. Con số này không phải bằng chứng mất dữ liệu.

**Về quyền:** phiên 03:34 không có 4672, khác với phiên của `vd.khoa`, nên chưa thấy dấu hiệu quyền quản trị hay leo thang.

## 5. MITRE ATT&CK
| Kỹ thuật | Bằng chứng | Tin cậy |
|---|---|---|
| T1133 External Remote Services | RDP mở ra Internet, không MFA | Cao |
| T1110.003 Password Spraying | 14 tài khoản, mỗi tài khoản 1 lần, cách nhau khoảng 6 phút | Cao |
| T1110 Brute Force | `198.51.100.77`, không thành công | Cao |
| T1078.002 Valid Accounts: Domain Accounts | Đăng nhập `dt.nga` thành công | Cao |
| T1059.003 Windows Command Shell | `cmd.exe` tương tác | Cao |
| T1033, T1069.001, T1016, T1018, T1069.002, T1135 | Lệnh trong Sysmon 1 (có lệnh, không có kết quả trong log) | Cao |
| T1021.002 SMB/Windows Admin Shares | 4624 và 5140 trên FS01 | Trung bình (chỉ thấy kết nối share) |
| T1053.005 Scheduled Task | Sysmon 1 và 4698 | Cao |
| T1036.005 Match Legitimate Name or Location | Tên task và đường dẫn giả OneDrive | Trung bình |
| *Đã cấu hình, chưa thấy chạy:* T1059.001, T1564.003 | Tham số `-nop -w hidden -ep bypass` trong `schtasks` | Thấp |
| *Không ánh xạ:* T1039, T1041 | Không có bằng chứng đọc hoặc lấy dữ liệu | Không áp dụng |

## 6. Severity và quyết định
**High, escalate.** Có tài khoản bị chiếm, có phiên tương tác, có duy trì truy cập, và phiên vẫn còn. Chưa nâng lên Critical vì chưa có bằng chứng mất dữ liệu hay quyền quản trị. Nâng lên Critical nếu có dấu hiệu đọc hoặc copy dữ liệu nhạy cảm, có đăng nhập vào DC hay tài khoản đặc quyền, hoặc script đã chạy kết nối ra ngoài.

## 7. Hành động đề xuất (tại thời điểm nhận ticket 07:05)
1. **Cắt quyền truy cập ngay.** Đăng xuất phiên 4 của `dt.nga` trên JUMP01, vô hiệu hoặc đặt lại mật khẩu `dt.nga`, liên hệ chính chủ để xác nhận. Chặn 3 IP ở edge (`192.0.2.146`, `203.0.113.188`, `198.51.100.77`), hạn chế RDP tới JUMP01 theo danh sách IP hoặc VPN, báo trước nhóm IT vì `vd.khoa` đang trực.
2. **Bảo toàn rồi gỡ duy trì truy cập, xong trước 09:00.** Xuất XML task và copy `odsync.ps1` kèm hash (không chạy), sau đó vô hiệu hoặc xóa task, rà thêm các task và mục khởi động tương tự, kiểm tra `powershell.exe` đã chạy script chưa.
3. **Mở rộng phạm vi và đóng lỗ hổng.** Thu thập log còn thiếu (5145 trên FS01, Security và Sysmon của máy trạm `dt.nga` và APP02, PowerShell 4104, Sysmon EID 3). Truy vết `DESKTOP-R8K2P1F`, hai IP và hash script trên toàn hệ thống. Kiểm tra mật khẩu 13 tài khoản bị dò, bật MFA hoặc bỏ phơi bày RDP. Thông báo cho chủ dữ liệu `Finance$`.
4. **Giao IT (việc vận hành riêng):** cập nhật credential của job trên APP02 trước khi mở khóa `svc_backup`, nếu không tài khoản sẽ bị khóa lại.

## 8. Khoảng trống phát hiện và rule đề xuất
- Rule hiện tại (30 lần trong 5 phút từ một IP) bỏ lọt password spraying chậm: mỗi tài khoản 1 lần mỗi 6 phút, dưới cả ngưỡng rule lẫn ngưỡng lockout (5 lần trong 15 phút).
- Rule bổ sung 1: nhiều tài khoản khác nhau thất bại từ một IP ngoài trong cửa sổ dài, hoặc đăng nhập thành công sau thất bại từ cùng IP (`detections/queries.spl`, truy vấn 3). Cần allowlist cho IP on-call.
- Rule bổ sung 2 (chưa viết): đăng nhập thành công từ IP ngoài lần đầu xuất hiện với tài khoản đó, và `WorkstationName` trùng với IP từng thất bại nhiều lần.
- Rule bổ sung 3: tạo scheduled task (4698) bởi tài khoản không phải quản trị, nhất là có `-w hidden`, `-ep bypass`.
- Nguồn log cần bổ sung: 5145 (FS01), PowerShell 4104, Sysmon EID 3, log máy trạm và APP02, log firewall outbound.

## 9. Giới hạn của bài và của dữ liệu
- Log là dữ liệu mô phỏng, đã lọc theo Event ID và ít nhiễu hơn thực tế. Các trường được đơn giản hóa so với Windows thật.
- `WorkstationName` ở đây được dùng làm điểm nối giữa hai IP. Ngoài đời trường này do client tự khai, có thể bị giả hoặc trùng tên mặc định.
- Ngoài đời còn các event như 4648, 4778, 4779, 4624 với `ElevatedToken`, RDP 25 khi kết nối lại phiên. Nếu kẻ tấn công vào lại phiên 4 thì sẽ có thêm dấu vết ở đó.
- Khi dùng NLA, RDP thất bại thường được ghi là type 3. Rule chỉ lọc `LogonType=10` có thể bỏ sót brute force RDP.
