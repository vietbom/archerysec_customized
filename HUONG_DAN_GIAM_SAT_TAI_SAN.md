# Hướng dẫn giám sát tài sản và VM trong ArcherySec

Cập nhật: 06/12/2026. Áp dụng cho menu **Attack Surface** trong mã nguồn hiện tại.

Tài liệu giải thích các tùy chọn trên giao diện, cách chạy và cách đọc kết quả. Hướng dẫn triển khai worker và các khác biệt cần bổ sung vào quyển báo cáo nằm trong [ATTACK_SURFACE.md](ATTACK_SURFACE.md).

## 1. Module làm gì?

Bạn khai báo phạm vi được giám sát (**scope**) rồi cho worker kiểm tra phạm vi đó. Với chế độ Nmap, worker khám phá các cổng TCP trong dải đã chọn, lưu tài sản/dịch vụ quan sát được và theo dõi thay đổi qua nhiều lần chạy.

```text
Khai báo scope trên web
→ Lưu cấu hình và công việc vào PostgreSQL
→ Worker nhận công việc
→ Nmap khám phá TCP / Python kiểm tra bổ sung
→ Lưu tài sản, dịch vụ, bằng chứng và thay đổi
→ Xem kết quả trên Attack Surface và thông báo trong ứng dụng
```

- **Scope:** một phạm vi có môi trường, target, phương thức, cổng và lịch chạy riêng. Có thể liên kết project scanner hoặc giám sát độc lập, không cần báo cáo bảo mật.
- **Monitoring group / system:** nhãn nhóm/hệ thống do bạn tự nhập để tổ chức các VM, ví dụ `Shared infrastructure`. Đây không phải project scanner và không tạo project mới.
- **Asset:** một IP trong scope đã được quan sát có dịch vụ TCP mở.
- **Service:** một cổng TCP được theo dõi trên asset, ví dụ `4000/tcp`.
- **Run:** một lượt khám phá hoặc kiểm tra kết nối.
- **Observation:** kết quả quan sát tại một thời điểm, ví dụ kết nối TCP được chấp nhận.
- **Change:** thay đổi so với dữ liệu đã lưu, ví dụ cổng mới hoặc dịch vụ mở lại.
- **Finding:** phát hiện từ báo cáo Gitleaks, Semgrep, Trivy hoặc ZAP, được quản lý trong luồng xử lý báo cáo riêng.

Một cổng mở không tự trở thành một finding hay được cộng vào tổng số lỗ hổng. Worker tài sản không tự chạy bốn scanner, không tự xác minh mọi lỗ hổng khai thác được và không tự tìm toàn bộ domain/subdomain ngoài phạm vi khai báo.

## 2. Điều kiện sử dụng

- Web và asset worker phải dùng cùng database PostgreSQL. Worker tài sản chạy `python manage.py monitor_attack_surface --loop`, tách khỏi worker Jira.
- Image của worker có Nmap khi dùng chế độ khám phá Nmap.
- Worker có đường mạng tới target; firewall cho phép những kết nối đã được phê duyệt. Không cần cài agent hoặc cung cấp tài khoản SSH/MongoDB trên DEV/UAT để khám phá TCP.
- Admin/Analyst hoặc superuser đang hoạt động có thể quản lý scope trong tổ chức của mình. Viewer cùng tổ chức có thể xem kết quả.
- Giao diện mới tạo scope với công tắc mạng tắt. Các scope cũ được migration giữ hành vi trước đó; không giả định mọi scope cũ đều đang tắt.

## 3. Thêm scope mới

Vào **Attack Surface → Add VM / network scope**. Với NodeGoat, có thể gắn scope DEV/UAT với project đang nhận báo cáo tương ứng. Với VM khác chỉ cần giám sát tài sản, chọn **Standalone monitoring (no scanner project)**; không cần tạo project hay chuẩn bị bốn báo cáo.

Trên màn hình lớn, form chia hai cột: **Scope and responsibility** bên trái và **Target and discovery** bên phải. Phần **Network checks and schedule**, xác nhận và nút lưu nằm phía dưới. Trên điện thoại, các phần được xếp thành một cột. Các trường có dấu `*` là bắt buộc.

### 3.1. Thông tin phạm vi và phương thức

| Nhãn trên giao diện | Ý nghĩa và cách nhập |
| --- | --- |
| **Name** | Bắt buộc. Tên dễ nhận biết, ví dụ `NodeGoat DEV VM`. |
| **Scanner project (optional)** | Không bắt buộc. Chọn project đang hoạt động trong tổ chức nếu muốn liên kết finding. Chọn `Standalone monitoring (no scanner project)` cho VM giám sát độc lập. Không ảnh hưởng đến khám phá TCP, lịch, owner hay thông báo. |
| **Monitoring group / system (optional)** | Tùy chọn, nhập tên hệ thống/nhóm bất kỳ, tối đa 150 ký tự, ví dụ `Shared infrastructure`, `Database servers`. Dùng được với cả scope độc lập và scope gắn project. Đây là nhãn tổ chức, không phải đối tượng project hay nhóm phân quyền mới. |
| **Environment** | Bắt buộc. Chọn `DEV`, `UAT` hoặc `Other`. Mỗi scope có lịch sử riêng. |
| **Target** | Bắt buộc. Nhập một IP, hostname hoặc CIDR hợp lệ. Ví dụ `192.168.60.137` hoặc `dev.devsecops.local`. Không nhập URL như `http://192.168.60.137:4000/login`. |
| **Allowed networks** | Bắt buộc khi Target là hostname. Khai báo các IP/CIDR mà DNS được phép trả về, mỗi dòng một mục. Ví dụ hostname DEV dùng `192.168.60.137/32`. Khi nhập IP trực tiếp có thể để trống. Đây là danh sách kiểm soát kết quả DNS, không phải danh sách tự mở rộng target. |
| **Discovery method** | `Automatic TCP discovery (Nmap)` khám phá cổng trong dải; `Monitor selected ports (Python)` chỉ kiểm tra danh sách cổng nhập tay. Chọn theo phạm vi được phép và mức tác động chấp nhận được. |
| **TCP discovery range** | Dùng cho Nmap. Mặc định `1-65535`; có thể nhập `22,80,443,4000,5000,8000-9000`. Chỉ các cổng nằm trong dải này được khám phá. Nmap chạy lại dải đó ở mỗi lượt, nhờ vậy có thể tìm cổng mới xuất hiện về sau. |
| **Additional / selected TCP ports** | Danh sách số cổng, ví dụ `22,4000`; tối đa 64 cổng, không nhập biểu thức khoảng ở trường này. Với Nmap đây là các cổng kiểm tra bổ sung, có thể để trống và không cần liệt kê mọi dịch vụ. Với Python selected đây là danh sách bắt buộc và cũng là giới hạn kiểm tra. |
| **HTTP observation ports** | Tùy chọn. Các cổng sẽ được quan sát HTTP bằng GET `/` nếu TCP mở, ví dụ DEV `4000`, UAT `5000`. Không tự quét mọi đường dẫn hay đăng nhập. Cần sửa giá trị mặc định cho phù hợp môi trường. |
| **HTTPS observation ports** | Tùy chọn. Các cổng quan sát HTTPS/TLS, ví dụ `443,8443`. Để trống nếu dịch vụ không dùng HTTPS. Cổng không được đồng thời nằm trong HTTP và HTTPS. |

Các cổng bổ sung và HTTP/HTTPS phải thuộc dải Nmap; với chế độ selected, HTTP/HTTPS phải nằm trong danh sách cổng selected. Nếu thu hẹp dải nhưng giữ các cổng HTTP mặc định ngoài dải, form sẽ báo lỗi.

Nếu để trống TCP discovery range ở chế độ Nmap, hệ thống dùng dải mặc định `1-65535`. Muốn giới hạn khám phá thì nhập dải cụ thể; muốn tắt kiểm tra thì dùng công tắc mạng.

Nmap hỗ trợ tối đa 16 địa chỉ mỗi scope; chế độ selected có giới hạn 256 địa chỉ. Nên bắt đầu bằng một IP VM. Các địa chỉ loopback, link-local, multicast và địa chỉ không xác định không được chấp nhận.

**Ví dụ chọn phương thức:** nếu chỉ chọn selected `22,4000`, dịch vụ mới `8080` sẽ chưa được tìm thấy. Nếu chọn Nmap với dải chứa `8080`, lần khám phá sau có thể tự bổ sung cổng đó dù chưa nhập trong Additional ports. Việc phát hiện vẫn phụ thuộc kết nối thực tế từ worker.

### 3.2. Người phụ trách và ngữ cảnh

| Nhãn trên giao diện | Ý nghĩa |
| --- | --- |
| **Owner** | Tùy chọn. Tên người/nhóm phụ trách scope. Asset kế thừa owner này nếu chưa gán owner riêng. Để trống sẽ hiển thị `Unassigned`; không tự suy luận chủ sở hữu. |
| **Business importance** | `Standard`, `Important`, `Critical`. Ngữ cảnh nghiệp vụ do người dùng khai báo, dùng cho điểm ưu tiên finding đã liên kết. |
| **Declared exposure** | `Unknown`, `Internal`, `Internet (declared)`. Thể hiện khai báo của người dùng, không phải kết luận tự động rằng dịch vụ truy cập được từ Internet. |

### 3.3. Công tắc và lịch chạy

| Nhãn trên giao diện | Cách dùng |
| --- | --- |
| **Allow network checks for this scope (master switch)** | Công tắc tổng. Tắt thì chặn cả Test connections, Discover now và lập lịch. Tắt scope đang hoạt động sẽ hủy việc chờ, yêu cầu dừng việc đang chạy và giữ lịch sử. |
| **Enable automatic scheduling** | Công tắc lịch tự động riêng. Tắt lịch vẫn cho phép thao tác thủ công nếu công tắc mạng đang bật. |
| **Schedule kind** | `Repeat every N minutes`: lặp theo phút. `Once at a specific date/time`: chạy một lần vào mốc được chọn. |
| **Scan interval (minutes)** | Chu kỳ cho chế độ lặp, từ **5 đến 10080 phút**. Mặc định 60. Trường này không xác định thời điểm của chế độ hẹn một lần. |
| **One-off date and time** | Khi bật lịch một lần, cần chọn một mốc trong tương lai. Lịch được tiêu thụ khi thực sự xếp hàng; run thất bại không tự tạo lượt retry. |
| **Schedule timezone** | Múi giờ của lịch hẹn: Việt Nam `UTC+07:00` hoặc `UTC`. Ví dụ 22:00 giờ Việt Nam tương ứng 15:00 UTC cùng ngày. Mốc hẹn được lưu UTC. |
| **I confirm this target/range is within the authorized monitoring scope** | Bắt buộc xác nhận phạm vi được phép trước khi lưu. |

Múi giờ lịch hẹn không tự thay đổi múi giờ hiển thị của mọi cột thời gian cũ. Bản Compose VM giữ `TIME_ZONE=UTC`; cần phân biệt giờ hẹn Việt Nam với timestamp lịch sử theo cấu hình ứng dụng.

Worker kiểm tra lịch theo vòng polling khoảng 5 giây, nhưng có thể đang xử lý lượt khác. Một scope chỉ có một công việc pending/running. Interval tính từ lúc xếp hàng; thời gian thực tế còn phụ thuộc độ dài lượt quét và tải worker.

Nếu worker ngừng đúng giờ hẹn, khi hoạt động lại nó sẽ xếp hàng lịch đã đến hạn một lần. Muốn bỏ mốc đã lỡ thì tắt automatic scheduling trước khi khởi động lại worker. Bật lại công tắc mạng có thể tiếp tục lịch đang lưu; kiểm tra lịch trước khi bật.

### 3.4. Lưu và chỉnh sửa

Bấm **Save scope** để lưu. Thao tác lưu riêng không đồng nghĩa đã có kết quả quét. Nếu đồng thời bật cả công tắc mạng và lịch, worker có thể lập tức nhận lịch đến hạn.

Sau khi đã có một run, kể cả connection test, các trường project, môi trường, target, allowlist, phương thức/dải và các danh sách cổng bị khóa để giữ cùng phạm vi so sánh. Vẫn sửa được tên nhóm/hệ thống, owner, business importance, declared exposure và lịch/công tắc. Muốn đổi phạm vi đã có lịch sử thì tạo scope mới; có thể tắt scope cũ để giữ lịch sử hoặc xóa sau khi đánh giá dữ liệu cần giữ. Điều này cũng áp dụng khi muốn chuyển scope độc lập đã có lịch sử sang gắn project.

## 4. Ví dụ chính xác cho lab hiện tại

| Trường | DEV | UAT |
| --- | --- | --- |
| Name | `NodeGoat DEV VM` | `NodeGoat UAT VM` |
| Project | Project nhận báo cáo DEV | Project nhận báo cáo UAT |
| Environment | `DEV` | `UAT` |
| Target | `192.168.60.137` | `192.168.60.131` |
| Allowed networks | Trống khi dùng IP trực tiếp | Trống khi dùng IP trực tiếp |
| Discovery method | Nmap | Nmap |
| TCP discovery range | `1-65535` nếu được phép | `1-65535` nếu được phép |
| Additional / selected TCP ports | Có thể để trống | Có thể để trống |
| HTTP observation ports | `4000` | `5000` |
| HTTPS observation ports | Trống | Trống |
| Test connections | `4000` | `22,5000` |
| Enable automatic scheduling ban đầu | Tắt | Tắt |

Giá trị owner, độ quan trọng, exposure và chu kỳ cần được chọn theo thực tế; không tự coi UAT là Internet-facing hoặc Critical chỉ dựa vào tên môi trường.

Nếu dùng hostname `dev.devsecops.local` hoặc `uat.devsecops.local`, cần điền Allowed networks lần lượt là `192.168.60.137/32` hoặc `192.168.60.131/32`. Bản `docker-compose.vm-sec.yml` đã có ánh xạ các hostname này trong container.

NodeGoat DEV publish `4000 → 4000`, UAT publish `5000 → 4000`: worker dùng cổng ngoài VM, nên UAT phải quan sát HTTP ở `5000`. Hai container MongoDB chỉ hiển thị `27017/tcp` và chưa publish ra IP VM trong thông tin lab đã cung cấp; không kỳ vọng quét IP VM sẽ thấy MongoDB. Không cần mở thêm cổng MongoDB để bổ sung kết quả giám sát.

VM PostgreSQL `192.168.60.129` là DB ArcherySec, không phải target của hai scope NodeGoat. Các IP bridge Docker `172.17.x`, `172.18.x`, `172.19.x` trên từng VM không thay cho IP VM truy cập từ worker.

### 4.1. VM khác không có báo cáo bảo mật

Ví dụ bạn muốn theo dõi một VM hạ tầng:

| Trường | Cách nhập |
| --- | --- |
| Name | Tên VM dễ nhận biết |
| Scanner project | `Standalone monitoring (no scanner project)` |
| Monitoring group / system | `Shared infrastructure` hoặc tên hệ thống bạn quản lý |
| Environment | `Other`, hoặc DEV/UAT nếu phù hợp |
| Target | IP thực tế của VM mà worker truy cập được |
| Owner | Người/nhóm phụ trách VM |
| Discovery / range | Nmap và dải TCP được phép; hoặc selected để chỉ theo dõi các cổng xác định |
| HTTP / HTTPS ports | Chỉ nhập các cổng dùng đúng giao thức; có thể để trống cả hai |

Lưu scope, bật kiểm tra mạng, thử kết nối rồi khám phá và cấu hình lịch như mục 5. Asset, service, thay đổi và thông báo được lưu/hiển thị bình thường. Không cần cài bốn scanner trên VM hay có pipeline upload. Trên danh sách sẽ thấy tên nhóm và nhãn Standalone monitoring; các số liệu này thuộc Attack Surface, không được cộng vào thống kê lỗ hổng của dashboard bảo mật.

## 5. Trình tự chạy lần đầu

1. Tạo scope, để lịch tự động tắt và lưu bằng **Save scope**.
2. Khi được phép kiểm tra, bật **Enable network checks** trên trang scope.
3. Trong **Test connections from the worker**, nhập vài cổng đã biết và bấm **Test connections**.
4. Mở kết quả, bấm **Refresh result** nếu đang pending/running và kiểm tra từng cổng.
5. Nếu kết nối/cấu hình phù hợp, quay lại scope và bấm **Discover now** để khám phá đúng dải đã khai báo.
6. Xem Discovery history, Discovered assets và Asset and service changes.
7. Sau khi kiểm chứng, vào **Edit scope / schedule** để bật lịch phù hợp.

Test connections chỉ TCP handshake với tối đa 5 cổng trong phạm vi được phép, tối đa 16 địa chỉ. Nó dùng chính asset worker, không chạy quét Nmap toàn dải, không gửi HTTP, không xác thực SSH và không cập nhật inventory/finding. Kết quả có thông tin về máy worker, IP đã phân giải, Nmap có sẵn hay không và việc worker sử dụng DB ứng dụng. Test vài cổng không chứng minh toàn bộ dải Nmap đều được phép đi qua firewall.

## 6. Đọc kết quả lượt chạy

### 6.1. Discovery history

Mở một run trong trang scope. Chú ý:

- **Run / UUID:** mã lượt chạy; phân biệt `Discovery` và `Connection test`.
- **Source:** thao tác thủ công (`manual`), lịch lặp (`scheduled`), lịch một lần (`one-time`) hoặc gọi qua lệnh sau triển khai (`deploy`).
- **Started / finished:** thời gian bắt đầu/kết thúc. Pending chưa có thời gian bắt đầu.
- **Observed from:** tên máy/container worker, thể hiện vị trí mạng đã quan sát target.
- **Configuration snapshot:** cấu hình của lượt chạy và các địa chỉ đã phân giải nếu thu thập được.
- **Nmap discovery coverage:** dải/count và bằng chứng hoàn tất của khám phá Nmap. Số cổng yêu cầu không phải số dịch vụ hay số lỗ hổng.
- **Observation warnings / error:** nguyên nhân cần rà soát; mở chi tiết thay vì chỉ nhìn nhãn trạng thái.

| Trạng thái run | Cách hiểu |
| --- | --- |
| `pending` | Đang chờ worker; chưa xác nhận target kết nối được. |
| `running` | Worker đã nhận việc và đang xử lý. |
| `complete` | Discovery hoàn thành trong phạm vi cấu hình mà không có cảnh báo được ghi nhận. Không chứng minh toàn ứng dụng an toàn. |
| `partial` | Có kết quả/cảnh báo cần xem. Nmap thiếu vẫn có thể lưu quan sát dương tính hợp lệ, nhưng không dùng lượt thiếu để đóng dịch vụ. |
| `failed` | Thu thập/xử lý lỗi, ví dụ DNS ngoài allowlist hoặc thiếu Nmap. Giữ inventory trước đó. |
| `cancelled` | Công việc đã bị hủy, ví dụ tắt công tắc mạng. |

**Riêng Connection test:** mã hiện tại ghi complete khi có ít nhất một cổng nhận kết nối; partial khi không có cổng nào nhận kết nối. Vì vậy phải xem từng dòng TCP, không diễn giải complete là tất cả cổng đều mở. Khi xóa scope, các run của scope cũng bị xóa nên không còn trong lịch sử để xem nhãn cancelled.

### 6.2. Kết quả TCP theo từng dòng

| Kết quả | Ý nghĩa |
| --- | --- |
| `open` | TCP được chấp nhận hoặc có bằng chứng Nmap quan sát cổng mở. Không tự là lỗ hổng. |
| `refused` | Kết nối bị từ chối rõ ràng tại thời điểm thử. Chưa đủ để ngay lập tức chuyển service cũ sang Closed. |
| `unknown` | Chưa xác định được, ví dụ timeout hoặc lỗi mạng. Không coi là bằng chứng dịch vụ đã đóng. |

Dùng các liên kết **Open / Refused / Unknown / All checks** để lọc. Mở **View evidence** để xem thông tin của đúng lượt chạy. Bằng chứng HTTP/TLS chỉ có trên những cổng được cấu hình và thu thập được.

Nếu TCP mở nhưng HTTP/TLS lỗi, cổng vẫn được ghi nhận mở; xem cảnh báo để phân biệt lỗi giao thức, chứng chỉ hoặc phản hồi. HTTPS theo IP có thể không khớp tên trên chứng chỉ. Việc đó không có nghĩa TCP đã đóng.

## 7. Đọc inventory tài sản và dịch vụ

Trang **Your monitored assets** đếm scope, asset và dịch vụ đang được ghi nhận Open trong các scope được hiển thị. Một IP thuộc hai scope được theo dõi riêng, không tự gộp thành một bản ghi toàn hệ thống.

Trong scope, mở một IP tại **Discovered assets** để xem:

- Owner riêng của asset hoặc owner kế thừa scope.
- First / last seen: lần đầu/cuối quan sát được dịch vụ mở; last checked là lần kiểm tra gần nhất.
- Reachability: `Reachable`, `Not confirmed`, `No open configured ports` theo bằng chứng hiện có. Máy chưa có TCP mở được xác nhận có thể chưa xuất hiện trong inventory.
- **Observed services:** cổng, trạng thái được ghi nhận, kết quả kiểm tra cuối và Latest open evidence.

Phân biệt **Recorded state** với **last check**: service có thể vẫn ghi Open trong khi lần kiểm tra cuối là Inconclusive, do timeout chưa đủ chứng minh đóng. `Not checked` nghĩa là lượt gần nhất không kiểm tra được dịch vụ đó, không phải kết quả đóng cổng.

Quy tắc theo dõi:

1. Lần đầu thấy TCP mở: tạo asset/service và ghi sự kiện mới.
2. Quét lại vẫn thấy: cập nhật cùng bản ghi, không tạo service trùng theo `(asset, TCP port)`.
3. Hai lượt discovery liên tiếp xác nhận connection refused: ghi Closed. Với Nmap, hai lượt phải đủ điều kiện hoàn tất; lượt thiếu/lỗi làm gián đoạn chuỗi xác nhận.
4. Lần sau thấy mở lại: cùng service được ghi Reopened/Open.
5. Timeout, filtered, mất mạng hoặc DNS lỗi: giữ trạng thái trước đó thay vì kết luận đóng.

Connection test không phải một lượt đối soát inventory. Asset và service không tự bị xóa khi không quan sát thấy; xóa scope là thao tác quản lý dữ liệu riêng ở mục 10.

## 8. Lịch sử thay đổi, bằng chứng và thông báo

**Asset and service changes / Change history** ghi các loại sự kiện đã hỗ trợ:

- Asset discovered: phát hiện asset lần đầu.
- New service: cổng mới được quan sát mở.
- Service reopened / Service closed: thay đổi trạng thái dịch vụ theo quy tắc xác nhận.
- HTTP headers changed: thay đổi những security header được theo dõi.
- TLS observation changed: thay đổi quan sát TLS được lưu.

HTTP chỉ GET `/`, không theo redirect, không đăng nhập, không lưu cookie hoặc response body. Các header được chọn gồm CSP, X-Frame-Options, X-Content-Type-Options và HSTS phù hợp HTTPS. TLS có thể lưu trạng thái xác minh, phiên bản và thời hạn chứng chỉ nếu thu thập thành công. Đây là quan sát kỹ thuật giới hạn.

Thông báo thay đổi được gửi vào chuông thông báo cho Admin/Analyst hoặc superuser đang hoạt động trong cùng tổ chức. Lần đầu tạo baseline cũng có thể thông báo phát hiện mới; quét lại không đổi không tạo thêm thông báo thay đổi. Module này không tự tạo ticket Jira cho sự kiện asset.

## 9. Liên kết finding và điểm ưu tiên

Với scope đã gắn project scanner, trong trang asset mở **Link an existing finding**. Scope độc lập không hiển thị thao tác này vì không có project để chọn finding; vẫn xem được đầy đủ inventory và lịch sử dịch vụ.

1. Chọn Static finding cho Gitleaks/Semgrep/Trivy hoặc Web finding cho ZAP.
2. Lấy `vuln_id` trong URL trang chi tiết finding và nhập vào **Finding UUID**.
3. Điền lý do finding thuộc asset này, rồi bấm **Link finding**.

Finding phải thuộc cùng project/tổ chức. Hệ thống không tự suy luận mọi finding của repository thuộc một VM chỉ từ IP. Liên kết đọc trạng thái/severity hiện tại của finding gốc. **Remove link** chỉ bỏ liên kết.

Điểm triage hiện tại = điểm severity (Critical 80, High 60, Medium 40, Low 20, Informational 5) + business importance (0/5/10) + declared Internet exposure (10 nếu được khai báo), tối đa 100. Finding Closed, False Positive hoặc Duplicate được loại khỏi ưu tiên. Mở **Why this priority?** để xem cách tính.

Ví dụ High 60 + Important 5 + Internal 0 = 65. Đây là quy tắc hỗ trợ sắp xếp xem xét, không thay severity, fingerprint hay số liệu báo cáo scanner và chưa phải mô hình rủi ro đã được kiểm định.

## 10. Tắt scope và xóa scope

**Disable network checks** dừng kiểm tra và giữ inventory/lịch sử. Công việc đang chạy nhận yêu cầu dừng; gói tin đã gửi và kết nối đang thực hiện không thể thu hồi tức thì.

**Delete scope** nằm ở bảng Monitoring scopes và trang chi tiết scope, dành cho người có quyền quản lý:

1. Bấm Delete scope để mở trang xác nhận; bước này chưa xóa dữ liệu.
2. Kiểm tra tên, project/nhóm, environment, target và số bản ghi sắp xóa.
3. Đánh dấu xác nhận rồi bấm **Delete scope permanently** để xóa; **Keep scope** để quay lại.

Thao tác xóa thực sự trong database gồm scope, asset, service, run khám phá/test, change và các liên kết asset–finding thuộc scope. Lịch của scope không còn chạy; việc chờ bị hủy, worker đang xử lý dừng ở lần kiểm tra hủy tiếp theo và tiếp tục xử lý scope khác. Thao tác không dừng/xóa VM, container hay dịch vụ NodeGoat ngoài thực tế.

**Project, báo cáo bốn scanner và finding gốc được giữ lại**, gồm trạng thái Open/Closed/False Positive. Xóa scope không có nút hoàn tác trong ứng dụng. Tạo lại cùng target sau khi xóa sẽ có scope/UUID/baseline mới, không khôi phục lịch sử cũ.

**Delete project** ở khu vực quản lý project bảo mật là chức năng khác: thao tác đó vẫn có thể xóa báo cáo/finding của project theo cơ chế hiện có. Với model mới, scope giám sát được giữ lại, chỉ bỏ liên kết với project đã xóa và trở thành standalone; inventory/lịch sử không bị xóa theo project. Những liên kết đến finding bị xóa sẽ không còn. Scope luôn thuộc tổ chức của tài khoản tạo, kể cả khi không gắn project, để phân quyền và gửi thông báo đúng tổ chức.

## 11. Rà soát khi chưa thấy kết quả

| Hiện tượng | Kiểm tra |
| --- | --- |
| Discover now hoặc Test connections bị khóa | Công tắc tổng đang tắt, hoặc tài khoản chỉ có quyền xem. |
| Pending kéo dài | Worker chưa chạy, đang bận hoặc dùng khác database. Xem worker logs. |
| Không phân giải hostname / DNS ngoài allowlist | Kiểm tra extra_hosts/DNS trong container và Allowed networks của scope. `/etc/hosts` VM không tự được kế thừa vào container. |
| Không tìm thấy Nmap | Rebuild image mới và tạo lại container worker; không chỉ restart container image cũ. |
| Test có refused/unknown | Kiểm tra IP/cổng, dịch vụ lắng nghe, port publish, route và firewall. Chưa đủ kết luận VM bị tắt. |
| Không thấy asset hoặc cổng MongoDB | Asset cần bằng chứng TCP mở; cổng chỉ nội bộ container chưa publish có thể không truy cập được từ worker. |
| Run partial | Mở warning/evidence; kiểm tra timeout, phạm vi, kết nối và HTTP/TLS. Không dùng kết quả thiếu để kết luận dịch vụ đã đóng. |
| Không thấy HTTP evidence cho cổng mới | Cổng được phát hiện TCP nhưng chưa được cấu hình quan sát HTTP/HTTPS. Scope đã có lịch sử cần tạo scope mới nếu thay danh sách cổng. |
| Không thấy thông báo mới | Kiểm tra có Change thực tế không, quyền nhận và tổ chức của tài khoản. |

Các lệnh kiểm tra chạy trên VM ArcherySec, trong thư mục Compose đang dùng:

```bash
docker compose ps
docker compose exec archerysec-asset-worker nmap --version
docker compose exec archerysec-asset-worker python manage.py showmigrations attack_surface
docker compose logs --tail=80 archerysec-asset-worker
```

Nếu giữ tên `docker-compose.vm-sec.yml`, thêm `-f docker-compose.vm-sec.yml` sau `docker compose`. Nmap và các migration mới phải hiện diện ở worker đang chạy; việc mã nguồn trên máy phát triển đã sửa không tự cập nhật container trên lab.

Phiên bản scope độc lập cần migration **`0004_standalone_scopes`**. Migration lấy tổ chức từ project của scope cũ, giữ UUID, inventory, cấu hình và lịch sử; không tạo project scanner. Khi triển khai, dừng asset worker, cập nhật/rebuild image, chạy migration trên web rồi khởi động lại worker cùng phiên bản. Bản Compose VM đã cấu hình web chạy migration trước khi worker khởi động qua healthcheck. Không xóa volume hoặc reset DB để cập nhật tính năng này.

## 12. Phân biệt với luồng bốn báo cáo scanner

| Nội dung | Nguồn và cách cập nhật |
| --- | --- |
| Asset, TCP service, HTTP/TLS evidence | Worker giám sát chủ động thu thập trong phạm vi scope. |
| Finding, severity, fingerprint, False Positive | Luồng xử lý báo cáo của Gitleaks, Semgrep, Trivy và ZAP hiện có. |
| Service Closed/Reopened | Kết quả theo dõi TCP; không tự đổi finding sang Closed/Open. |
| Finding Closed/Reopened | Cơ chế quản lý/đối soát finding của báo cáo scanner; không suy ra chỉ từ một cổng đóng. |

Để mô tả đúng trong báo cáo, gọi đây là khám phá tài sản/dịch vụ có phạm vi và giám sát thay đổi định kỳ, có ngữ cảnh do người dùng khai báo. Chưa phải khám phá toàn bộ Internet, kiểm kê chủ sở hữu tự động hay xác minh khai thác mọi lỗ hổng.
