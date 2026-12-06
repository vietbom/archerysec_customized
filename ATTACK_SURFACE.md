# Giám sát tài sản DEV/UAT — cập nhật khám phá Nmap ngày 06/12/2026

Đây là module mới `attack_surface`, tách khỏi luồng nhận báo cáo và quản lý finding của Gitleaks, Semgrep, Trivy, OWASP ZAP. Không cần thay đổi file CI hiện có để tiếp tục upload báo cáo.

Hướng dẫn từng tùy chọn trên UI, ví dụ DEV/UAT và cách đọc kết quả: [HUONG_DAN_GIAM_SAT_TAI_SAN.md](HUONG_DAN_GIAM_SAT_TAI_SAN.md).

## Chức năng đã bổ sung

- Menu **Attack Surface**, trang danh sách phạm vi giám sát, tài sản, dịch vụ, lịch sử chạy và thay đổi.
- Khai báo IP VM, hostname hoặc CIDR; gắn project, DEV/UAT, người phụ trách, mức quan trọng và phạm vi phơi bày do người dùng khai báo. Phạm vi Nmap tối đa 16 địa chỉ; chế độ theo dõi cổng chọn sẵn giữ giới hạn cũ 256 địa chỉ / 64 cổng nhập tay.
- Hostname được phân giải thành IP. Mọi IP trả về phải thuộc danh sách IP/CIDR cho phép đã khai báo; kết nối trong lần chạy dùng chính IP đã kiểm tra. Chưa có tìm kiếm/đoán subdomain hoặc phát hiện mọi máy ngoài phạm vi.
- Phạm vi mới mặc định dùng **Nmap TCP connect (`-sT`)**, khám phá **TCP `1–65535` trên mỗi lần chạy**, kể cả các cổng người dùng chưa nhớ để khai báo. Có thể thu hẹp dải khám phá. Không yêu cầu quyền root, không dùng NSE, dò OS hay dò phiên bản dịch vụ. Máy có cổng TCP được quan sát mở mới được ghi nhận là tài sản phát hiện.
- Nmap chạy trong worker; không cần cài agent hoặc Nmap trên VM DEV/UAT. Worker điều phối công việc, Nmap thực hiện bước khám phá. Sau khám phá, Python kiểm tra lại các cổng mới, các dịch vụ đã biết và cổng bổ sung tùy chọn; HTTP/TLS vẫn dùng các cổng enrichment được cấu hình. Chưa tự nhận diện chính xác ứng dụng/protocol trên mọi cổng lạ.
- Các scope cũ được migration giữ chế độ `selected` (Python kiểm tra danh sách cổng cũ), không tự mở rộng từ một vài cổng sang toàn bộ TCP. Muốn dùng Nmap với scope cũ đã có lịch sử, tạo scope mới và tắt lịch scope cũ nếu không còn dùng. Scope chưa có lịch sử có thể đổi phương thức trên UI.
- Tài sản dùng khóa `(scope, IP)`; dịch vụ dùng `(asset, TCP port)`. Cùng IP trong hai môi trường có lịch sử riêng. Không dùng khóa này thay fingerprint finding.
- Ghi nhận lần đầu/cuối thấy tài sản/dịch vụ, cổng mới, cổng mở lại, cổng đóng, thay đổi security headers và quan sát TLS. Mỗi lần chạy lưu cấu hình, IP đã phân giải, máy worker quan sát, kết quả từng cổng, thời gian và cảnh báo.
- Cổng được ghi nhận đóng sau **hai lần kiểm tra liên tiếp cùng nhận connection refused**; với chế độ Nmap, cả hai lần phải có khám phá đầy đủ. Timeout, filtered, không tới được mạng hay DNS lỗi không chứng minh cổng đã đóng. Lần khám phá thiếu vẫn nhập các kết quả dương tính hợp lệ, nhưng bỏ qua đóng dịch vụ và đặt lại chuỗi xác nhận refused. Dịch vụ và tài sản không tự bị xóa.
- HTTP chỉ GET `/` trên các cổng HTTP/HTTPS đã chọn. Không theo redirect, không đăng nhập, không lưu cookie hoặc response body. Lưu các security header được chọn, mã HTTP, trạng thái xác minh chứng chỉ TLS và ngày hết hạn nếu xác minh thành công. TCP mở nhưng HTTP/TLS lỗi vẫn được ghi TCP mở và kèm cảnh báo.
- Có giới hạn thời gian HTTP tổng cộng, 16 luồng kết nối bổ sung, ngân sách thu thập 15 phút sau phân giải DNS. Nmap dùng `-Pn -n -T3 --max-rate 500 --max-retries 2 --host-timeout 240s`, timeout tiến trình tối đa 260 giây/host và tuân theo ngân sách còn lại. Đây là mức trần, không ép tốc độ tối thiểu. Mỗi run tối đa 4096 cặp IP/cổng để kiểm tra bổ sung; vượt giới hạn ghi partial và không đóng dịch vụ. XML Nmap tối đa 16 MiB, đọc bằng parser chống entity bên ngoài, xác minh target/dải cổng/count/hoàn tất trước khi cho phép đối soát đóng.
- Lần chạy thất bại không cập nhật inventory. Worker gián đoạn quá 45 phút được đánh dấu failed; lần sau cần chạy lại, không coi đó là một lần kiểm tra thành công. Không âm thầm chuyển về vài cổng nhập tay khi worker thiếu Nmap: run sẽ failed với thông báo cài dependency/rebuild image.
- Chạy thủ công, định kỳ hoặc qua lệnh sau triển khai. Chỉ một lần chạy pending/running trên mỗi scope; worker nhận việc bằng cập nhật trạng thái có điều kiện. Đây là giám sát định kỳ, không phải giám sát mọi thay đổi theo thời gian thực.
- Thông báo thay đổi trong chuông hiện có, gửi cho Admin/Analyst của cùng tổ chức. Lần đầu tạo baseline cũng có thông báo phát hiện tài sản/dịch vụ. Chạy lại không đổi không phát sinh thông báo thay đổi.
- Người dùng liên kết finding có sẵn với tài sản bằng `vuln_id` và lý do. Chỉ liên kết trong cùng project/tổ chức. Liên kết đọc trạng thái finding hiện tại, không sao chép finding; gỡ liên kết không xóa finding.
- Điểm ưu tiên hỗ trợ triage: Critical 80, High 60, Medium 40, Low 20, Informational 5; cộng 0/5/10 theo mức quan trọng, cộng 10 nếu được khai báo Internet; tối đa 100. Closed/FP/Duplicate bị loại khỏi ưu tiên. Công thức này là quy tắc minh bạch của đồ án, chưa phải mô hình rủi ro đã được kiểm định. Không thay severity gốc hoặc fingerprint.
- Admin/Analyst quản lý; người dùng đã đăng nhập cùng tổ chức xem dữ liệu. Các thao tác sửa/chạy/liên kết dùng POST và CSRF.

## Thiết lập trên lab

Module không cần dependency Python mới, nhưng chế độ khám phá tự động yêu cầu **binary Nmap trong worker**. Dockerfile Ubuntu đang dùng đã thêm package `nmap` (Dockerfile Alpine cũng được bổ sung package). Web và worker phải dùng cùng phiên bản mã nguồn và **cùng cấu hình database** với bản đang chạy. Không tạo database khác để bật chức năng này.

Sau khi cập nhật mã nguồn, sử dụng môi trường Python/container của ứng dụng đang chạy. Kiểm tra kế hoạch migration trước:

```bash
python manage.py showmigrations attack_surface
python manage.py migrate attack_surface --plan
python manage.py migrate attack_surface
python manage.py collectstatic --noinput
```

Migration `attack_surface/0001_initial.py` tạo sáu bảng riêng; `0002_nmap_discovery.py` bổ sung phương thức/dải khám phá và bằng chứng Nmap của run. Các bản ghi scope đang tồn tại được giữ `selected`, scope mới mặc định `nmap`. Không sửa cột finding hay tính lại số liệu cũ. Nếu `--plan` có migration cũ chưa áp dụng, cần kiểm tra sự chênh lệch phiên bản trước; không dùng `--fake`. Bản `0001` đã được xác minh áp dụng trên PostgreSQL local ở lượt xử lý sự cố khởi động; bản `0002` chưa tự áp dụng lên DB vận hành trong lần cải tiến Nmap này.

Khởi động lại web để nạp mã nguồn và static mới. Chạy worker riêng, giữ cùng `DJANGO_SETTINGS_MODULE`, `DB_HOST`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, secret và timezone mà web đang dùng:

```bash
python manage.py monitor_attack_surface --loop
```

Hoặc chạy một đợt để kiểm tra/đặt lịch từ hệ điều hành:

```bash
python manage.py monitor_attack_surface --limit 10
```

Worker cần tới được IP DEV/UAT. Tên như `nodegoat-dev` trong một Docker network có thể không phân giải từ server ArcherySec; có thể dùng IP VM và cổng được publish. Không mặc định kết quả quan sát từ mạng lab đồng nghĩa dịch vụ truy cập được từ Internet.

Nếu ứng dụng chạy trong Docker Compose, có thể chạy worker thành container riêng dùng cấu hình dịch vụ web đã có:

```bash
docker compose exec archerysec python manage.py migrate attack_surface --plan
docker compose exec archerysec python manage.py migrate attack_surface
docker compose exec archerysec python manage.py collectstatic --noinput
docker compose run -d --no-deps --name archerysec-attack-surface-worker archerysec python manage.py monitor_attack_surface --loop
```

Các container phải được rebuild/recreate từ mã nguồn mới trước các lệnh trên. Nếu có worker giám sát cũ đang chạy, dừng trước khi nâng schema và thay bằng image mới sau đó. Khởi động `db` trước, không dùng `--no-deps` cho web khi database còn chưa chạy. Bản Compose hiện tại dùng `./dbdata`; không xóa thư mục này để cập nhật.

```bash
docker compose build archerysec
docker compose up -d db
docker compose up -d --force-recreate archerysec
# Chờ web hoàn thành migration và khởi động; kiểm tra dependency/schema:
docker compose exec archerysec nmap --version
docker compose exec archerysec python manage.py showmigrations attack_surface
```

Lệnh `compose run` phía trên dùng `--no-deps` chỉ sau khi web/DB đã hoạt động. Nó dùng image/environment/network của dịch vụ `archerysec`, không khai báo DB riêng và không publish thêm cổng web. Không chạy lệnh tạo container cùng tên lần nữa khi worker cũ còn tồn tại. Khi cập nhật image cần dừng/thay worker theo quy trình triển khai lab. Nếu dịch vụ web mang tên khác, thay `archerysec` bằng tên dịch vụ thật. Container `compose run` cần được quản lý vòng đời tại lab; ví dụ systemd ở `systemd/system/archerysec-attack-surface.service.example`, sửa đường dẫn, user và EnvironmentFile trước khi cài.

## Luồng sử dụng với hai VM

1. Mở **Attack Surface → Add VM / network scope**. Tạo DEV, chọn project nhận báo cáo DEV, điền IP VM DEV, owner; giữ **Automatic TCP discovery (Nmap)** và dải mặc định `1–65535`, xác nhận phạm vi được phép giám sát. Không cần liệt kê đủ từng cổng dịch vụ. HTTP/HTTPS ports là cấu hình quan sát bổ sung, không giới hạn những cổng TCP Nmap được khám phá trong dải.
2. Tạo UAT tương tự với VM/project UAT. Không tự thay đổi cách GitLab/Jenkins ánh xạ nhánh sang project.
3. Bấm **Discover now**. Trang tạo công việc trong database; worker xử lý. Xem trạng thái complete/partial/failed và bằng chứng tại **Discovery history**. Nếu pending mãi, kiểm tra worker và DB của worker.
4. Bật **Allow network checks** khi cho phép kiểm tra mạng. **Enable automatic scheduling** là công tắc lịch riêng: chọn lặp theo phút hoặc một lần theo ngày giờ. Tắt lịch vẫn cho phép Discover now; tắt công tắc mạng chặn cả test và discovery, hủy pending và yêu cầu dừng running. Scope mới tạo trên UI mặc định tắt kiểm tra mạng; migration giữ hành vi các scope cũ.
5. Lần đầu Nmap tìm thấy `22,4000`, lưu thành hai dịch vụ. Triển khai thêm dịch vụ `8080` dù không ghi trong danh sách cổng bổ sung: lần khám phá kế tiếp tự phát hiện, lưu service mới và thông báo. Đóng dịch vụ, hai lần khám phá đầy đủ cùng kiểm tra bổ sung nhận refused sẽ ghi service closed. Bật lại: cùng service được ghi reopened. Cổng nằm ngoài dải khám phá đã chọn vẫn không được tự mở rộng phạm vi.
6. Vào asset, gán owner riêng nếu khác owner chung. Chọn **Link an existing finding**, lấy UUID từ tham số `vuln_id` trên trang chi tiết finding, ghi lý do liên kết. Ưu tiên hiển thị dùng trạng thái/severity hiện tại của bản ghi đó.
7. Với quét sau triển khai, có thể gọi trên máy có môi trường ứng dụng bằng SSH/hook đã được quản lý:

```bash
python manage.py monitor_attack_surface --scope UUID_CUA_SCOPE --limit 10
```

Lệnh xếp hàng scope rồi xử lý một đợt pending theo thời gian tạo, tối đa `--limit`; nếu có nhiều công việc chờ, worker loop tiếp tục xử lý. Chưa tự sửa Jenkinsfile hoặc GitLab CI để gọi lệnh này. Lệnh in trạng thái run; phát hiện thay đổi tài sản không tự trở thành security gate của pipeline.

## Phạm vi bảo toàn và giới hạn

Không thay parser, hàm normalize, `identity_hash`, `dup_hash`, cơ chế đối soát/auto-close finding, bảo toàn False Positive, liên kết lịch sử báo cáo, severity hay thống kê cũ. Chỉ bổ sung liên kết điều hướng ở menu và dashboard project. Worker mới không gọi hàm import/triage finding hoặc sửa ticket Jira.

Một cổng TCP là điểm tiếp xúc quan sát được, không tự là lỗ hổng. HTTP/TLS ở đây là xác minh kỹ thuật giới hạn; không tự xác nhận mọi finding khai thác được, không tự gắn FP. Không tự xác minh chủ sở hữu hay Internet exposure. Nếu DNS đổi IP, IP cũ chuyển reachability unknown, giữ lịch sử; không tự kết luận IP cũ đã ngừng sử dụng. Asset chưa có cổng được quan sát mở sẽ không xuất hiện trong inventory. Không quét UDP; Nmap mặc định khám phá toàn bộ TCP `1–65535`, chế độ selected chỉ kiểm tra danh sách nhập tay. Scope đã có lịch sử khóa project/môi trường/target/phương thức/dải khám phá/port để tránh so sánh khác phạm vi; tạo scope mới khi đổi phạm vi.

Mỗi scope có baseline riêng; một IP khai báo trong nhiều scope được đếm theo từng scope. Số tài sản/cổng không cộng vào tổng vulnerability dashboard. Kiểm thử vòng đời tự động dùng SQLite tạm; chưa chạy Nmap tới hai VM DEV/UAT thật trong lần cập nhật này. Cần kiểm tra đường kết nối từ worker và chạy thử một scope VM sau triển khai trước khi bật lịch rộng hơn.

## Những nội dung khác quyển báo cáo cần bổ sung

| Vị trí | Nội dung cập nhật | Mức thay đổi |
| --- | --- | --- |
| Chương 1 — phạm vi ASM và giới hạn | Bổ sung khám phá có phạm vi, kiểm kê owner, quan sát TCP/HTTP/TLS, giám sát định kỳ; giữ rõ giới hạn phát hiện subdomain, xác minh khai thác và Internet exposure | Mở rộng năng lực so với bản chỉ tổng hợp kết quả scan |
| Chương 2 — kiến trúc | Bổ sung module Asset Monitoring, database queue/worker và đường kết nối đến VM; luồng này độc lập với upload report | Thêm khối kiến trúc |
| Chương 2 — mô hình dữ liệu | Scope, DiscoveryRun, Asset, Service, Change, FindingLink; lịch sử quan sát, owner, scope/env/project | Sáu bảng mới; không đổi mô hình fingerprint finding |
| Chương 2 — xử lý dữ liệu | Nêu khóa tài sản/dịch vụ và quy tắc refused/timeout; phân biệt vòng đời dịch vụ với Open–Closed–Re-open finding | Luồng mới, không thay mô tả parser bốn công cụ |
| Chương 2 — khám phá tự động (cập nhật 06/12) | Worker gọi Nmap `-sT` khám phá lại dải TCP, mặc định `1–65535`; phân tích XML, nhận cổng ngoài danh sách nhập tay, kiểm tra dịch vụ mới/đã biết và bảo toàn trạng thái khi quét thiếu | Thay phần cũ nói chỉ dùng socket với một vài cổng đã khai báo; không thay định danh finding |
| Chương 3 — thực nghiệm Nmap | IP VM → lần đầu `22,4000` → dịch vụ mới `8080` → lần khám phá tiếp theo tự bổ sung → hai refused sau khám phá đầy đủ → closed → reopened; minh họa riêng trường hợp timeout/filtered | Phải lấy dữ liệu thật tại lab, không dùng fixture làm số liệu thực nghiệm |
| Chương 2 — ưu tiên | Công thức ưu tiên riêng, nguồn ngữ cảnh do người dùng khai báo, không thay severity scanner; Closed/FP/Duplicate không tham gia ưu tiên | Bổ sung cách triage theo ngữ cảnh |
| Chương 3 — triển khai | Cấu hình DEV/UAT, worker dùng DB chung, network vantage, chu kỳ quét và migration | Thêm cấu hình vận hành |
| Chương 3 — thực nghiệm | Chụp và đo thực tế phát hiện cổng mới, hai refused, timeout, reopened, thông báo, owner và liên kết finding | Cần demo/đo trên lab; không dùng dữ liệu giả làm kết quả thực nghiệm |
| Kết luận | Đánh giá khả năng ASM mở rộng cùng giới hạn quan sát; không tuyên bố ASM đầy đủ, liên tục thời gian thực hay tự xác minh mọi lỗ hổng | Cập nhật nhận định đúng phạm vi đã thử |

Chưa chỉnh sửa file Word hoặc dữ liệu thực nghiệm đã nộp.

## Bổ sung ngày 06/12/2026: lịch chạy và kiểm tra kết nối

Các thay đổi dưới đây thuộc module giám sát tài sản, không thay luồng parse/định danh finding của bốn scanner.

| Lựa chọn cho từng scope | Cách hoạt động |
| --- | --- |
| Lặp theo phút | Bật công tắc mạng và lịch; chọn Repeat every N minutes, nhập 5–10080 phút. Không chạy chồng hai công việc trên cùng scope. |
| Một lần theo ngày giờ | Chọn Once at a specific date/time và múi giờ Việt Nam hoặc UTC. Lưu mốc UTC riêng, không phụ thuộc giờ hệ điều hành. Khi thực sự xếp hàng, lịch được tiêu thụ; không tự chạy lại hay tự retry nếu run thất bại. |
| Bật/tắt phạm vi | Allow network checks là công tắc tổng. Tắt sẽ hủy việc chờ và ghi yêu cầu dừng việc đang chạy, kể cả khi bật lại ngay. Worker kiểm tra yêu cầu trong lúc điều phối/Nmap và trước khi ghi inventory. Dừng có độ trễ; DNS, kết nối đang thực hiện và gói tin đã gửi không thể thu hồi ngay. |
| Khám phá ngay | Discover now xếp hàng sau khi lưu scope hợp lệ và bật công tắc mạng; không phụ thuộc bật lịch. Vẫn cần worker và có thể phải chờ công việc khác. |

**Test connections**: sau khi lưu thông tin, mở scope và nhập tối đa 5 cổng TCP trong phạm vi đã cho phép. Worker thực hiện phân giải DNS/kiểm tra allowlist và TCP handshake. Kết quả lưu IP đích, trạng thái từng cổng, máy worker quan sát, khả năng tìm thấy binary Nmap và xác nhận truy cập DB của worker. Đây là loại `DiscoveryRun.kind=connectivity`, không chạy Nmap, không gửi HTTP, không tạo/sửa Asset, Service, Change hay finding. Test tối đa 16 địa chỉ mỗi scope. Kết quả open/refused/unknown không kiểm tra tài khoản SSH, quyền hệ điều hành hay chứng minh an toàn ứng dụng. Công tắc tổng tắt sẽ chặn cả thao tác test.

Pending kéo dài có thể do worker chưa chạy, đang bận, dùng sai database hoặc lỗi DB; chưa được xem là kết nối thành công. Trang kết quả có nút Refresh result. Connection test không thay đổi lịch interval và không tính là lần xác nhận dịch vụ đóng.

Lịch có độ trễ theo vòng polling 5 giây, thời gian công việc đang chạy và tải worker. Nếu worker dừng đúng giờ hẹn, lần polling sau khi hoạt động lại sẽ xếp hàng lịch đã đến hạn một lần. Muốn bỏ lịch đã lỡ, tắt automatic scheduling trước khi khởi động lại worker. Interval tính từ lần xếp hàng, không cam kết chạy đúng từng mốc. Chưa có cửa sổ bảo trì lặp theo thứ trong tuần.

### Mô hình bốn VM: ứng dụng/worker, PostgreSQL, DEV và UAT

```text
VM ArcherySec (Docker)
  web -> scope, lịch, queue -> PostgreSQL VM
  asset-worker -> đọc queue -> Nmap/Python -> VM DEV và VM UAT
       -> lưu inventory, bằng chứng, thay đổi -> PostgreSQL VM
  jira-worker -> xử lý hàng đợi Jira hiện có (chức năng riêng)
```

Web và worker là các container dùng cùng image ứng dụng và cùng DB. Worker là tiến trình Python `python manage.py monitor_attack_surface --loop`; Nmap là công cụ worker gọi. Không cần cài agent, SSH key, Python hay Nmap trên DEV/UAT để khám phá TCP. Dịch vụ trên DEV/UAT phải lắng nghe ở IP mà worker truy cập được; cổng chỉ bind localhost trong VM không được quan sát từ xa.

**Rà soát trước khi bật lịch:**

1. VM ứng dụng đi được đến PostgreSQL TCP 5432. Web, asset-worker và jira-worker dùng cùng DB_HOST/DB_NAME/DB_USER/DB_PASSWORD. DB có schema ứng dụng hiện có và migration mới. Không mount `dbdata` của VM ứng dụng vào web/worker khi PostgreSQL nằm ở VM riêng.
2. PostgreSQL listen trên địa chỉ phù hợp. Firewall và `pg_hba.conf` cho phép đúng DB/user và IP nguồn ứng dụng mà DB thực tế nhìn thấy, có thể là IP VM ứng dụng do NAT. Không mở HBA cho mọi nguồn hay dùng trust để bỏ xác thực. Reload PostgreSQL sau khi quản trị viên cập nhật cấu hình.
3. Container worker có route đến IP DEV/UAT. Firewall/ACL cho phép lưu lượng trong dải đã phê duyệt; hostname cần DNS trả IP trong allowlist. Test vài cổng không đảm bảo toàn dải không bị lọc. Không cần mở một cổng nhận lệnh worker trên DEV/UAT.
4. Rebuild image có Nmap; chạy migration trước worker mới; đồng bộ giờ VM/NTP. Giữ `TIME_ZONE` của ứng dụng giống bản đang chạy (mặc định UTC), tránh đổi cách ghi timestamp của các chức năng cũ. Scope có múi giờ hẹn riêng nên vẫn chọn được giờ Việt Nam.
5. Thử vài cổng và một VM trước, vào khoảng thời gian được phép. Phạm vi, lịch và bật/tắt độc lập cho DEV/UAT. TCP connect có thể tạo log/tải; không có cấu hình đảm bảo quét không gây ảnh hưởng. Module không chạy NSE, OS detection hay version probing. Hiện giới hạn Nmap là `--max-rate 500`, `-T3`, host timeout 240 giây; chưa có bộ chỉnh tốc độ riêng trên UI. Môi trường nhạy cảm có thể dùng selected/thu hẹp dải, chạy thủ công hoặc hẹn một lần ngoài giờ. Đổi phạm vi sau khi có lịch sử cần tạo scope mới.

Trên DEV/UAT có thể kiểm tra dịch vụ lắng nghe, không cần cài worker:

```bash
ip -br address
ss -lnt
# Xem tiến trình bằng tài khoản có quyền phù hợp:
sudo ss -lntp
# Nếu dịch vụ chạy Docker:
docker ps --format 'table {{.Names}}\t{{.Ports}}'
```

Mẫu `docker-compose.lab.yml` dành cho **database ứng dụng đã tồn tại ở VM PostgreSQL riêng**. Đây là file thay thế độc lập, không gộp với Compose DB local và không chạy hai web cùng chiếm cổng 8000. Nếu lab có Compose quản lý riêng, chỉ thêm asset-worker cùng image/environment/network tương đương; không bắt buộc đổi cách vận hành web.

```bash
# Trên VM ứng dụng, tại thư mục mã nguồn ArcherySec:
cp .env.lab.example .env.lab
# Sửa .env.lab: IP PostgreSQL, tài khoản DB đang dùng và secret hiện tại.
chmod 600 .env.lab
# Dừng asset worker cũ trước khi thay image/schema nếu đã chạy.
docker compose -f docker-compose.lab.yml build archerysec
# Áp dụng migration vào DB riêng; backup theo quy trình lab trước khi nâng cấp.
docker compose -f docker-compose.lab.yml run --rm --no-deps archerysec python manage.py migrate --noinput
docker compose -f docker-compose.lab.yml up -d archerysec asset-worker jira-worker
docker compose -f docker-compose.lab.yml ps
docker compose -f docker-compose.lab.yml exec asset-worker nmap --version
docker compose -f docker-compose.lab.yml exec asset-worker python manage.py showmigrations attack_surface
docker compose -f docker-compose.lab.yml logs --tail=80 -f asset-worker
```

Compose lab không tạo DB, tài khoản ứng dụng hoặc nạp lại fixtures: web thu thập static files rồi chạy Gunicorn để dùng DB/user hiện có. Với DB hoàn toàn mới cần quy trình khởi tạo ứng dụng riêng. `.env.lab` thực tế được loại khỏi Git. Hai worker không publish cổng web, tự khởi động lại khi tiến trình lỗi hoặc Docker khởi động lại. Giữ worker Jira nếu đang sử dụng Jira. Mẫu không cấu hình TLS reverse proxy hay thay các dịch vụ quét khác, và chưa được áp dụng vào lab trong lần sửa code này.

Luồng vận hành: tạo DEV scope gắn project DEV, UAT scope gắn project UAT → lưu → bật công tắc mạng khi được phép → Test connections → xem kết quả → Discover now → bật lịch phù hợp. Nếu bật lịch ngay khi lưu, worker có thể chạy discovery trước thao tác test; muốn test trước thì để lịch tắt đến khi kiểm tra xong.

### Đối chiếu với nhận xét cũ và cập nhật quyển

| Nội dung từng thiếu | Hiện làm được | Giới hạn cần trình bày |
| --- | --- | --- |
| Khám phá tài sản/điểm tiếp xúc | Từ IP/hostname/CIDR khai báo, Nmap phát hiện TCP mở, cả cổng xuất hiện sau trong dải cho phép | Không tự tìm mọi domain/subdomain/VM ngoài phạm vi; không quét UDP |
| Kiểm kê chủ sở hữu | Owner theo scope, override theo asset; gắn project, DEV/UAT | Người dùng nhập/gán, chưa tự xác minh chủ sở hữu |
| Ưu tiên theo ngữ cảnh | Liên kết finding với asset; điểm triage kết hợp severity, độ quan trọng và exposure khai báo | Không thay severity, không EPSS/threat intelligence; chưa tự suy luận code finding thuộc VM nào |
| Xác minh | Kết nối TCP, HTTP header, TLS giới hạn; lưu bằng chứng và góc quan sát | Không tự xác minh khai thác hay tự kết luận FP |
| Giám sát thay đổi | Định kỳ/lịch hẹn, lịch sử và thông báo trong ứng dụng khi asset/cổng/header/TLS đổi | Polling, phụ thuộc worker/network/phạm vi; không thời gian thực |

**Chỗ cần bổ sung so với quyển trong lần này:** chương 2 thêm công tắc scope, hai kiểu lịch, UTC/múi giờ và queue connection test; chương 3 thêm sơ đồ bốn VM, cấu hình DB/network, lệnh worker và demo bật/tắt–test–hẹn giờ. `0003_scope_controls` bổ sung trường trên các bảng asset, không thay định danh hay mô tả xử lý bốn báo cáo. Word chưa được sửa. Kết quả kiểm thử tự động không thay số liệu thực nghiệm thật trên DEV/UAT.

### Bản Compose đã điền cho VM sec của lab

File `docker-compose.vm-sec.yml` dành riêng cho VM ArcherySec `192.168.60.58`, PostgreSQL `192.168.60.129`, DEV `192.168.60.137` và UAT `192.168.60.131`. Có thể lưu nội dung thành `docker-compose.yml` tại thư mục mã nguồn trên VM, hoặc dùng trực tiếp bằng tùy chọn `-f`. File này khai báo environment trực tiếp, không cần `.env.lab`; mẫu `.lab.yml` phía trên vẫn là lựa chọn cấu hình khác, không dùng đồng thời.

Các container ứng dụng dùng chung cấu hình DB/secret và ánh xạ tên miền bằng `extra_hosts`; thêm alias `dev.devsecops.local` cho VM DEV. Web chạy migration rồi collectstatic và Gunicorn; hai worker chờ healthcheck trang đăng nhập thành công. Worker Jira và worker tài sản chạy hai lệnh riêng. Compose dùng database/tài khoản đang có, không chạy lại bước tạo user/nạp fixtures trong `init.sh`. Giữ secret hiện tại nếu trước đó lab đã cấu hình `DJANGO_SECRET_KEY` riêng. Không có service DB hay mount `dbdata` trong bản VM này.

```bash
# Thực hiện trên VM sec, trong thư mục mã nguồn cập nhật:
docker compose -f docker-compose.vm-sec.yml config --quiet
docker compose -f docker-compose.vm-sec.yml build archerysec
docker compose -f docker-compose.vm-sec.yml up -d
docker compose -f docker-compose.vm-sec.yml ps
docker compose -f docker-compose.vm-sec.yml exec archerysec-asset-worker nmap --version
docker compose -f docker-compose.vm-sec.yml logs --tail=80 -f archerysec-asset-worker
```

Nếu đã lưu thành `docker-compose.yml` trên VM thì bỏ `-f docker-compose.vm-sec.yml` khỏi các lệnh. Không đổi file Compose DB local trên máy phát triển chỉ để chạy cấu hình VM. Khi nâng cấp DB, giữ bản sao lưu theo quy trình lab. Chưa thực thi triển khai hoặc quét DEV/UAT bằng file này từ môi trường phát triển.

### Quản lý xóa scope (06/12/2026)

Thêm Delete scope ở danh sách và trang chi tiết, có trang xác nhận kèm số bản ghi liên quan. Admin/Analyst hoặc superuser trong cùng tổ chức được xóa bằng POST có CSRF và xác nhận. Xóa scope trong DB đồng thời xóa inventory, lịch sử và liên kết asset–finding của scope; giữ project, báo cáo scanner và finding gốc. Việc đang chờ bị hủy; worker đang chạy phát hiện scope/run đã xóa và dừng ở điểm kiểm tra hủy tiếp theo, tiếp tục xử lý các scope khác. Xóa không thay đổi dịch vụ thật trên DEV/UAT. Nếu chỉ cần dừng kiểm tra và giữ lịch sử thì dùng công tắc mạng.

Không phát sinh migration mới cho chức năng xóa. So với quyển, cần bổ sung thao tác quản lý vòng đời scope và phạm vi dữ liệu bị xóa ở phần giao diện/vận hành; không đổi chuẩn hóa, định danh hay vòng đời finding của bốn scanner.

### Scope độc lập và form hai cột (06/12/2026)

Scope có thể giám sát VM không có project scanner hoặc báo cáo Gitleaks/Semgrep/Trivy/ZAP. Trường Project có lựa chọn `Standalone monitoring (no scanner project)` và thêm `Monitoring group / system` để nhập nhãn hệ thống/nhóm tùy ý. Không tạo project giả hay đưa dịch vụ TCP vào tổng finding. Scope gắn project vẫn liên kết finding thủ công theo cơ chế hiện có; scope độc lập không có thao tác liên kết finding.

`0004_standalone_scopes` bổ sung tổ chức sở hữu trực tiếp và nhãn nhóm cho scope; Project trở thành khóa ngoại tùy chọn với `SET_NULL`. Migration điền tổ chức từ project của dữ liệu cũ, không đổi UUID, phạm vi, lịch hay bản ghi inventory/run. Quyền đọc/ghi và người nhận thông báo dùng tổ chức của scope kể cả khi không có project. Người dùng không chọn hoặc truyền tổ chức khác qua form. Tên nhóm có thể sửa sau khi có lịch sử; các trường phạm vi và project vẫn bị khóa sau run đầu tiên.

Hai vòng đời được tách: Delete scope xóa dữ liệu giám sát và giữ dữ liệu bảo mật; Delete project vẫn xóa dữ liệu bảo mật theo chức năng project hiện có nhưng giữ scope giám sát, bỏ liên kết project. Xóa finding sẽ xóa các liên kết đến finding đó, không xóa inventory dịch vụ. Việc xóa tổ chức vẫn tuân theo quan hệ sở hữu của ứng dụng.

Form thêm/sửa scope sử dụng hết chiều rộng nội dung: hai cột thông tin quản lý và cấu hình khám phá, phần lịch/công tắc/xác nhận ở dưới; màn hình nhỏ xếp một cột. Các trang danh sách, scope, asset và xác nhận xóa đều hiển thị được tên nhóm của scope độc lập.

**Khác biệt cần cập nhật vào quyển:** phần mô hình dữ liệu/kiến trúc ghi scope thuộc tổ chức và liên kết project là tùy chọn; phần vận hành bổ sung VM không có báo cáo bảo mật, nhãn nhóm, hai loại xóa độc lập và bố cục form mới. Đây là mở rộng module giám sát tài sản; không thay cách parse/chuẩn hóa, fingerprint, FP, đối soát hay tổng báo cáo của bốn scanner. Word chưa được sửa. Xem hướng dẫn cụ thể tại [HUONG_DAN_GIAM_SAT_TAI_SAN.md](HUONG_DAN_GIAM_SAT_TAI_SAN.md).

**Triển khai:** dừng asset worker trước khi nâng cấp, dùng cùng image/schema cho web và worker. Áp dụng `python manage.py migrate --noinput` trước khi chạy worker mới; kiểm tra `showmigrations attack_surface` có `0004_standalone_scopes`. Compose VM có bước migrate lúc web khởi động và worker chờ web healthy. Mã nguồn đã sửa không đồng nghĩa lab đã được cập nhật.

**Kiểm chứng lần bổ sung scope độc lập (06/12/2026):** 175/175 kiểm thử đạt trong lượt chạy chung trên database SQLite tạm, gồm migration/backfill giữ scope và run cũ, tạo scope không cần project, cách ly tổ chức, thông báo, lịch/worker, đóng–mở lại dịch vụ, hai loại xóa và hồi quy bốn scanner/dashboard/References/FP/profile. Chrome headless đã kiểm tra 9 trang desktop và 8 trang mobile 390 px không tràn ngang; kiểm tra form có hai cột trên desktop. Dữ liệu giao diện là dữ liệu minh họa, các phép khám phá trong lượt này được mock; chưa áp dụng migration hay quét VM thật trên lab. Ảnh và kết quả tại `.artifacts/attack-surface-review/`.

## Kiểm thử

```bash
python manage.py test attack_surface scanners dashboard.test_regressions dashboard.test_scanner_summaries archerysecurity.test_references archerysecurity.test_scanner_references user_management.test_profile_password --settings=archerysecurity.settings.test_dashboard --noinput
```

Đây là cấu hình test database riêng, không dùng DB vận hành. Bao gồm kiểm tra migration mới tạo đúng bảng/ràng buộc và khớp model, phân quyền/CSRF, DNS allowlist, loại bỏ cookie/body, upload/lifecycle bốn scanner và FP. Các phép khám phá trong test được mock, không tự quét VM thật.

Kết quả kiểm tra ngày 05/12/2026: **121/121 test đạt** trong lượt chạy chung trên SQLite tạm, Django system check không ghi nhận lỗi. Đã kiểm tra hiển thị năm trang mới bằng Chrome headless, cùng ba trang ở kích thước điện thoại 390 px không tràn ngang. Ảnh và kết quả kiểm tra giao diện nằm tại `.artifacts/attack-surface-review/`, sử dụng dữ liệu minh họa và phục vụ tài nguyên từ máy cục bộ; không phải số liệu thực nghiệm trên DEV/UAT.

Cập nhật 06/12/2026: **139/139 test đạt** trong lượt chạy chung; kiểm tra lại 19 test Nmap/migration sau khi hoàn thiện help text cũng đạt. Migration được kiểm tra giữ scope cũ ở `selected`, không thay bằng full TCP. Giao diện năm trang và ba trường hợp mobile đã được kiểm tra lại. Ngoài mock, đã chạy **Nmap 7.80 thật với UID 9901 (không root)** trong container kiểm thử riêng, chỉ quét hai cổng giả `43031–43032` của chính container: phát hiện cổng ban đầu, tự thêm cổng thứ hai không nằm trong danh sách nhập tay và nhận `refused` sau khi dịch vụ dừng. Bằng chứng tại `.artifacts/nmap-review/real-nmap-results.json`. Kiểm thử này xác minh tích hợp binary/XML/thao tác kết nối; chưa phải phép đo quét toàn bộ TCP hoặc kết quả trên DEV/UAT thật. Container web/database đang chạy không được rebuild, migration `0002` chưa áp dụng tự động và chưa có lượt quét Nmap đến VM thật.
