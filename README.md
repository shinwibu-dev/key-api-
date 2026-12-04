# API Key Quota & Token Checker

Công cụ chạy **hoàn toàn cục bộ** để kiểm tra hạn mức (quota), số dư, danh sách model
khả dụng và RPM/TPM của nhiều API key thuộc nhiều provider.

- Backend: FastAPI (Python 3.12+), bind cứng `127.0.0.1`
- Frontend: HTML/CSS/JS thuần, không build step
- Vault: mã hóa Fernet (AES-128-CBC + HMAC), khóa lưu ở `data/.vault.key`

## Chạy

```bash
python -m pip install -r requirements.txt
python run.py                # mở http://127.0.0.1:8787
python run.py --port 9000 --no-browser
```

## Provider hỗ trợ

| Provider | Endpoint quota | Ghi chú |
|---|---|---|
| `openai_compat` | `/v1/models` | Mọi gateway tương thích OpenAI |
| `openrouter` | `/api/v1/key`, `/api/v1/credits` | Có số dư thật |
| `deepseek` | `/user/balance` | CNY |
| `siliconflow` | `/v1/models` | |
| `moonshot` | `/v1/models` | |
| `anthropic` | `/v1/models` | Header `anthropic-ratelimit-*` |
| `gemini` | `/v1beta/models` | |
| `xpiki` | `/api/public/key-status` | credits + RPM/TPM |
| `milionseek` (`100milionseek`) | `/v1/models` | Quota qua header `x-quota-*` |
| `custom` | cấu hình tay | GET hoặc POST, map JSON path |

`auto` sẽ tự dò provider từ base URL và hình dạng response.

## Mô hình bảo mật

Thiết kế giả định máy của bạn **có thể đã bị nhiễm malware**: mọi thứ ghi ra đĩa đều
được coi là có thể bị đọc, nên:

1. **Key chỉ tồn tại dạng ciphertext trên đĩa.** `vault.json` chứa token Fernet;
   plaintext chỉ nằm trong RAM khi đang kiểm tra.
2. **Không lộ plaintext qua API.** Mọi response chỉ trả `masked_key` (`sk-ab...yz12`).
   Có test riêng khẳng định key thật không xuất hiện trong response, trong `vault.json`,
   trong CSV/JSON export hay trong backup.
3. **Chặn tự động nhãn chứa secret.** Nếu bạn dán key vào ô "Nhãn", nó bị mask trước khi
   lưu — trước đây lỗi này ghi thẳng key ra đĩa dạng plaintext.
4. **SSRF bị chặn.** Base URL trỏ tới loopback / private / link-local / cloud metadata
   (`169.254.169.254`) bị từ chối trước khi gửi request. Ghi đè khi thật sự cần bằng
   `QUOTA_ALLOW_PRIVATE_HOSTS=1` (ví dụ proxy nội bộ).
5. **Chống DNS-rebinding.** Mọi request (kể cả GET) phải có `Host` header thuộc
   `127.0.0.1`, `localhost`, `::1`. Thêm host khác qua `QUOTA_ALLOWED_HOSTS=a,b`.
6. **Chống CSRF.** Request ghi (POST/DELETE...) có `Origin` không phải localhost bị chặn.
7. **Header bảo vệ:** `Content-Security-Policy` (không inline script), `X-Frame-Options: DENY`,
   `nosniff`, `no-referrer`, `Cache-Control: no-store`.
8. **CSV injection:** ô export bắt đầu bằng `=`, `+`, `-`, `@` được escape.
9. **Vault hỏng không làm sập app:** file hỏng được đổi tên thành
   `vault.json.corrupt-<timestamp>` và app khởi động với vault rỗng, kèm cảnh báo trên UI.

## Giới hạn & hiệu năng

- `POST /api/check/batch` tối đa **200 key**/lần (`MAX_BATCH_KEYS`).
- Body rỗng (`{}` bị bỏ qua) = kiểm tra tất cả; `{"ids": []}` = **không kiểm tra gì**
  (trước đây hiểu nhầm thành "tất cả").
- Batch ghi đĩa **một lần** cho cả lô. Trước đây ghi từng key nên 200 key mất ~90 giây;
  nay ~0.02 giây.
- `_compact_result_for_disk()` bỏ `raw_json` khi lưu: `vault.json` của 200 key giảm từ
  18 MB xuống ~1 MB. `raw_json` vẫn được giữ trong RAM cho Inspector.
- `GET /api/keys` không trả `raw_json` (tiết kiệm vài MB/response); Inspector tự gọi
  `GET /api/keys/{id}` khi bạn mở chi tiết. Dùng `?traces=true` nếu cần full payload.

## Chọn model để probe RPM/TPM

Probe tốn token thật, nên chỉ dùng model rẻ:

- Khớp theo **token nguyên vẹn**, không phải substring. Trước đây `"mini"` khớp với
  `gemini-2.5-pro` khiến tool probe model đắt nhất.
- Nếu không có model rẻ nào trong danh sách, **không probe** thay vì đoán bừa.
- `o1/o3/o4/gpt-5` dùng `max_completion_tokens`; model khác dùng `max_tokens`.
  Có fallback tự thử tham số còn lại khi gặp HTTP 400.

## Test

```bash
python -m pytest -q     # 180 test
```

`tests/test_hardening.py` là bộ hồi quy cho các lỗi bảo mật/hiệu năng ở trên.

## Biến môi trường

| Biến | Ý nghĩa |
|---|---|
| `QUOTA_ALLOW_PRIVATE_HOSTS=1` | Cho phép base URL trỏ tới IP nội bộ (mặc định chặn) |
| `QUOTA_ALLOWED_HOSTS=a,b` | Thêm Host header được chấp nhận |
