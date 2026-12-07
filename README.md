# ONEAction

Foydalanuvchi **o'ziga tegishli (yoki yozma ruxsat olingan)** saytlarni eng so'nggi CVE zaifliklariga qarshi tekshiradigan SaaS platforma.

> **Asosiy qoida:** domen egaligi (DNS TXT yoki fayl orqali) tasdiqlanmaguncha hech qanday sayt skanerlanmaydi.
> Bu qoida ikki joyda tekshiriladi: API (`POST /api/v1/scans` → 403) va skaner worker'ning o'zida (`scanner/internal/guard`).

## Stek

| Qism | Texnologiya |
|---|---|
| Backend API | Go + Echo v4 |
| Skaner worker | Go, alohida jarayon/konteyner (read-only, `cap_drop: ALL`, non-root) |
| Frontend | Next.js 15 (App Router) + TypeScript |
| Baza | PostgreSQL 17 |
| Navbat / kesh | Redis 7 |
| Zaiflik manbalari | NVD API 2.0, CVE.org (cvelistV5), CISA KEV (rejada) |

## Arxitektura

```
 Brauzer ──► Next.js (frontend/) ──► Go API (backend/) ──► PostgreSQL
                                        │  auth: ro'yxatdan o'tish/kirish (argon2id + JWT)
                                        │  1) domen qo'shish → token
                                        │  2) egalikni tasdiqlash (DNS/fayl)
                                        │  3) faqat o'z, tasdiqlangan domeni → skan navbatga
                                        ▼
                                  Redis navbat (faqat scan_id)
                                        ▼
                         Skaner worker (scanner/, izolyatsiya)
                           claim: scan'ni atomik "running" qiladi
                           guard: egalik (bazadan qayta) + private IP rad (har ulanishda)
                           fingerprint: sarlavhalar, cookie, meta generator
                           match: cve_affected oraliqlari bilan solishtirish
                           → technologies + findings jadvallari
```

## Papka tuzilmasi

```
backend/                 Go API
  cmd/api/               main: DB ulanish, migratsiya, Redis, HTTP
  migrations/            SQL sxema (embed qilingan, API ishga tushganda qo'llanadi)
  internal/auth/         argon2id parol hash, JWT, middleware
  internal/database/     pgx pool + migratsiya ishlatuvchi
  internal/repo/         PostgreSQL repository (users, domains, scans, findings)
  internal/queue/        Redis'ga skan vazifasini yuborish
  internal/httpapi/      REST marshrutlar + integratsion testlar
  internal/verification/ domen egaligini tasdiqlash (DNS TXT / fayl)
scanner/                 Go skaner worker
  cmd/worker/            Redis BRPOP sikli, parallel ishlovchilar
  internal/guard/        egalik + private IP + redirect doirasi qoidalari
  internal/fingerprint/  texnologiya/versiya aniqlash (passiv)
  internal/version/      versiyalarni solishtirish (1.1.1f, 2.4.49 ...)
  internal/match/        NVD uslubidagi versiya oraliqlarini tekshirish
  internal/store/        worker uchun PostgreSQL so'rovlari
  internal/scan/         to'liq skan jarayoni + integratsion testlar
  internal/feeds/        NVD CVE API 2.0 va CISA KEV klientlari, bazaga yozish
  cmd/cvesync/           CVE bazasini yangilab turuvchi buyruq
frontend/                Next.js + TS (/dashboard)
deploy/                  docker-compose + Dockerfile'lar
go.work                  ikkala Go modulini birlashtiradi
```

## API

| Metod | Yo'l | Auth | Izoh |
|---|---|---|---|
| GET | `/healthz` | yo'q | holat |
| POST | `/api/v1/auth/register` | yo'q | `{"email","password"}` (parol 10+ belgi) → token |
| POST | `/api/v1/auth/login` | yo'q | → token (24 soat). IP bo'yicha ~10 so'rov/daqiqa |
| GET | `/api/v1/me` | Bearer | joriy foydalanuvchi |
| GET/POST | `/api/v1/domains` | Bearer | ro'yxat / qo'shish `{"name","method":"dns"\|"file"}` |
| POST | `/api/v1/domains/{id}/verify` | Bearer | egalikni tekshirish |
| GET/POST | `/api/v1/scans` | Bearer | ro'yxat / boshlash `{"domain_id"}` (tasdiqlanmagan → 403) |
| GET | `/api/v1/scans/{id}` | Bearer | skan + texnologiyalar + findings |
| GET | `/api/v1/domains/{id}` | Bearer | domen + tasdiqlash ko'rsatmasi (DNS/fayl) |
| GET | `/api/v1/billing/plans` | yo'q | rejalar |
| GET | `/api/v1/billing` | Bearer | joriy reja, holat, foydalanish |
| POST | `/api/v1/billing/checkout` | Bearer | `{"plan":"pro"\|"business"}` → Stripe Checkout URL |
| POST | `/api/v1/billing/portal` | Bearer | Stripe mijoz portali URL (bekor qilish, karta, hisob-fakturalar) |
| POST | `/api/v1/billing/webhook` | Stripe imzosi | obuna o'zgarishlari |
| GET | `/api/v1/admin/stats`, `/admin/users?q=`, `/admin/audit` | Admin | statistika, foydalanuvchilar, audit jurnali |
| PATCH | `/api/v1/admin/users/{id}` | Admin | `{"role","disabled","can_scan"}` |
| POST | `/api/v1/admin/users/{id}/plan` | Admin | `{"plan","months"}`: rejani qo'lda berish |
| POST | `/api/v1/admin/users/{id}/cancel-subscription` | Admin | obunani bekor qilish (Stripe'da ham) |

Har bir foydalanuvchi faqat o'z domen va skanlarini ko'radi (boshqasiniki → 404).

## Domen egaligini tasdiqlash

1. `POST /api/v1/domains` `{"name":"https://www.example.com/"}` → nom `example.com` ga tozalanadi, token va uchala usul ko'rsatmasi qaytadi.
2. Foydalanuvchi quyidagidan **birini** joylaydi (eng osoni birinchisi):
   - **Meta-teg:** bosh sahifa `<head>`ida `<meta name="oneaction-verify" content="<token>" />`
   - **Fayl:** `https://example.com/oneaction-verify.txt` (yoki `/.well-known/oneaction-verify.txt`) ichida `<token>`
   - **DNS:** `_oneaction-challenge.example.com` (yoki domenning o'zi) TXT = `oneaction-verify=<token>`
3. `POST /api/v1/domains/{id}/verify` → uchala usulni bir vaqtda tekshiradi. Muvaffaqiyatda `verified_at` va qaysi usul ishlagani yoziladi; aks holda 422 va har usul uchun aniq sabab (`checks[].reason`: `meta_not_found`, `file_mismatch`, `dns_not_found`, `dns_mismatch` + `found` …).
4. Shundan keyingina `POST /api/v1/scans` qabul qilinadi. Bu qoida hamma uchun, admin uchun ham bir xil.

Tekshiruvchi ichki/xususiy IP manzillarga ulanmaydi va boshqa domenga redirectni rad etadi (faqat `www.` varianti ruxsat). Frontend sahifani ochiq turganda har 30 soniyada avtomatik tekshiradi; «Hozir tekshirish» 2 daqiqa davomida har 5 soniyada tekshiradi.

## Skaner qanday ishlaydi

1. Worker Redis'dan `scan_id` oladi, domenni **bazadan** o'qiydi (navbatdagi ma'lumotga ishonmaydi).
2. `verified_at` bo'sh bo'lsa → skan `refused`, saytga umuman so'rov yuborilmaydi.
3. Domen private/ichki IP'ga (127.0.0.1, 10.x, 169.254.169.254 va h.k.) ochilsa → `refused`. Bu tekshiruv har bir TCP ulanishda ham takrorlanadi (DNS rebinding'dan himoya). Redirect domen doirasidan chiqsa → `refused`.
4. Bosh sahifaga bitta oddiy GET (HTTPS, keyin HTTP). `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`, cookie nomlari va `<meta name="generator">`'dan texnologiya/versiya aniqlanadi.
5. Versiyasi aniq bo'lgan har bir texnologiya `cve_affected` jadvalidagi oraliqlar bilan solishtiriladi va mos kelganlari `findings`ga yoziladi (CISA KEV'dagilari birinchi).

### Xavfsizlik sozlamalari tekshiruvi (v0.8, `scanner/internal/checks`)

Faqat tasdiqlangan domenda, oddiy GET so'rovlar va TLS handshake bilan (payload, forma yuborish yoki login urinishi YO'Q). So'rovlar ketma-ket, 150 ms oraliq bilan, bitta skanga ko'pi bilan 60 ta. Har bir ulanish guard orqali: faqat ommaviy IP, redirect domen ichida, begona domendagi fayllar yuklanmaydi.

- **Sarlavhalar:** CSP (yo'q/zaif), HSTS (yo'q/qisqa), X-Frame-Options/frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy.
- **TLS:** HTTPS yo'q, sertifikat muddati o'tgan / tez tugaydi / domenga mos emas / ishonchsiz, TLS 1.0/1.1 yoqilgan, HTTP→HTTPS redirect yo'q.
- **Cookie:** Secure, HttpOnly (sessiya cookie'lari), SameSite.
- **CORS:** istalgan Origin'ni qaytarish (credentials bilan bo'lsa — high).
- **Ochiq fayllar:** `/.git`, `/.env*`, zaxira arxivlar va SQL dump'lar, konfiguratsiya zaxiralari, phpinfo, server-status, phpMyAdmin, .DS_Store, directory listing, ochiq admin/login sahifa (info), security.txt yo'qligi (info). Topilma faqat fayl mazmuni tasdiqlasa qayd etiladi (catch-all 200 sahifalar soxta signal bermaydi).
- **Ma'lumot oshkorligi:** versiyali Server sarlavhasi, X-Powered-By va shunga o'xshash sarlavhalar, debug/stack-trace xato sahifalari.
- **JS kutubxonalar:** `<script src>` URL'lari va (faqat shu domendagi) fayl boshidagi banner orqali jQuery, jQuery UI, lodash, underscore, Bootstrap, AngularJS, moment, Handlebars, DOMPurify, Vue versiyalari aniqlanadi va CVE bazasi bilan solishtiriladi.

Har bir topilma: nom, xavf darajasi (CVSS taxminiy), tavsif, tuzatish tavsiyasi (frontendda uz/en/ru). Cheklov: kod mantiqidagi xatolar (SQLi, XSS) faol test talab qiladi va tekshirilmaydi.

## CVE bazasi (cvesync)

`cvesync` zaiflik ma'lumotlarini ikki rasmiy manbadan oladi:

- **NVD CVE API 2.0** (`services.nvd.nist.gov`). Har bir CVE'ning tavsifi, CVSS bahosi va ta'sirlangan dastur/versiya oraliqlari (CPE) `cves` va `cve_affected` jadvallariga yoziladi. Faqat "a" (dastur) turidagi CPE'lar saqlanadi, chunki skaner shularni aniqlaydi. Rad etilgan (Rejected) CVE'lar hech qachon mos kelmaydi.
- **CISA KEV katalogi.** Hujumlarda haqiqatan ishlatilayotgan CVE'lar `in_cisa_kev=true` bilan belgilanadi va natijalarda birinchi turadi.

Birinchi ishga tushishda butun NVD bazasi yuklanadi (taxminan 300 ming CVE). API kalitsiz bu taxminan 20 daqiqa oladi, [bepul NVD API kaliti](https://nvd.nist.gov/developers/request-an-api-key) bilan esa 2-3 daqiqa. Keyingi ishga tushishlarda faqat oxirgi sinxronlashdan beri o'zgarganlari olinadi. Holat `feed_state` jadvalida saqlanadi. Sinxronlash xato bilan to'xtasa, keyingi safar o'sha joydan qayta boshlanadi.

```bash
cd scanner
go run ./cmd/cvesync                 # bir marta
go run ./cmd/cvesync -interval 2h    # har 2 soatda
go run ./cmd/cvesync -skip-nvd       # faqat KEV
```

API kamida bir marta ishga tushirilgan bo'lishi kerak, chunki jadvallarni u yaratadi.

## Frontend sahifalari

`/` bosh sahifa, `/register` va `/login`, `/dashboard` (domenlar va skanlar), `/domains/{id}` (DNS/fayl ko'rsatmasi, tasdiqlash, skan boshlash), `/scans/{id}` (natijalar, avtomatik yangilanadi), `/billing` (reja va to'lov).

Hozircha JWT brauzerning `localStorage`ida saqlanadi. Ishlab chiqarishdan oldin uni httpOnly cookie'ga o'tkazish tavsiya etiladi.

## To'lov (Stripe)

| Reja | Narx (ko'rinadigan) | Domenlar | Skan/oy |
|---|---|---|---|
| Free | $0 | 1 | 5 |
| Pro | $29/oy | 10 | 200 |
| Business | $99/oy | 100 | 2000 |

Limitlar `backend/internal/billing/plans.go`da. Limitdan oshsa API `402` qaytaradi, frontend esa `/billing`ga havola ko'rsatadi. Haqiqiy to'lanadigan summa Stripe'dagi Price bilan belgilanadi, shuning uchun ikkalasini bir xil saqlang.

Ulash tartibi:
1. Stripe dashboard'da (avval **Test mode**da) ikkita mahsulot yarating: Pro va Business, har biriga oylik takrorlanuvchi narx (Price). Ularning `price_...` id'larini `.env`dagi `STRIPE_PRICE_PRO` va `STRIPE_PRICE_BUSINESS`ga yozing.
2. `STRIPE_SECRET_KEY`ga `sk_test_...` kalitini yozing.
3. Webhook: lokal sinov uchun [Stripe CLI](https://docs.stripe.com/stripe-cli) bilan `stripe listen --forward-to localhost:8080/api/v1/billing/webhook`. U bergan `whsec_...` qiymatini `STRIPE_WEBHOOK_SECRET`ga yozing. Serverda esa Stripe dashboard → Webhooks'da shu manzilni qo'shing va `customer.subscription.created/updated/deleted` hodisalarini tanlang.
4. Stripe dashboard → Settings → Billing → Customer portal'ni yoqing (obunani bekor qilish va reja almashtirish uchun).

Reja faqat imzosi tekshirilgan webhook orqali o'zgaradi. To'lovdan keyingi redirect hech kimni o'zi yangilamaydi. Takroriy webhook hodisalari bir marta qo'llanadi.

## Admin paneli

`.env`dagi `ADMIN_EMAILS` (vergul bilan ajratilgan) ro'yxatidagi email'lar doim admin bo'ladi: ro'yxatdan o'tganda yoki API qayta ishga tushganda. Admin `/admin` sahifasida:

- statistikani ko'radi: foydalanuvchilar, domenlar, skanlar, pullik obunalar, taxminiy oylik daromad;
- foydalanuvchiga kirishni yopadi yoki ochadi (bloklangan foydalanuvchining tokeni darhol ishlamay qoladi), skanerlashni alohida yopadi yoki ochadi;
- boshqa foydalanuvchiga admin rolini beradi yoki oladi;
- rejani qo'lda beradi (muddatli yoki muddatsiz, to'lovsiz) va obunani bekor qiladi (Stripe obunasi bo'lsa, Stripe'da ham bekor qilinadi);
- har bir amal audit jurnaliga yoziladi.

Himoya: admin API'lari faqat admin roli bor JWT bilan ishlaydi (boshqalarga 403). O'zingizni yoki `ADMIN_EMAILS`dagi hisobni bloklab yoki admin'likdan chiqarib bo'lmaydi. Email'ni `ADMIN_EMAILS`dan o'chirish admin rolini avtomatik olmaydi: uni paneldan olib tashlang.

## Ishga tushirish (Windows / macOS / Linux)

Talablar: Go 1.26+, Node.js 20+, Docker Desktop.

```bash
# 1. Baza va Redis
docker compose -f deploy/docker-compose.yml up -d

# 2. API → http://localhost:8080/healthz  (sxemani o'zi yaratadi)
cd backend && go run ./cmd/api

# 3. CVE bazasini to'ldirish (yangi terminalda, birinchi marta uzoqroq)
cd scanner && go run ./cmd/cvesync

# 4. Worker (yangi terminalda)
cd scanner && go run ./cmd/worker

# 5. Frontend (yangi terminalda) → http://localhost:3000/dashboard
cd frontend && npm install && npm run dev
```

Sozlamalar `.env.example`da: undan nusxa olib `.env` yarating. API, worker va cvesync `.env`ni o'zi o'qiydi (joriy yoki yuqori papkadan). Ishlab chiqishda `JWT_SECRET` bo'sh bo'lsa API tasodifiy kalit oladi (qayta ishga tushganda tokenlar bekor bo'ladi). `APP_ENV=production` bo'lsa, 32+ belgili `JWT_SECRET` majburiy.

### Testlar

Unit testlar bazasiz ishlaydi. Integratsion testlar alohida, **tozalanadigan** test bazasini talab qiladi:

```bash
docker exec -it oneaction-postgres-1 psql -U oneaction -c "CREATE DATABASE oneaction_test"
# PowerShell: $env:TEST_DATABASE_URL="postgres://oneaction:oneaction@localhost:5432/oneaction_test?sslmode=disable"
export TEST_DATABASE_URL="postgres://oneaction:oneaction@localhost:5432/oneaction_test?sslmode=disable"
cd backend && go test ./...
cd ../scanner && go test -p 1 ./...
```

Hammasini konteynerda: `.env`ni `deploy/` ichiga ko'chirib `JWT_SECRET` bering, so'ng `docker compose -f deploy/docker-compose.yml --profile app up --build`.

## Hozirgi holat (v0.8)

Tayyor:
- PostgreSQL repository va avtomatik migratsiyalar
- Ro'yxatdan o'tish/kirish (argon2id, JWT HS256, rate-limit), har bir domen egasiga bog'langan
- API → Redis → worker navbati
- Skaner yadrosi: passiv fingerprint, versiya solishtirish, findings
- CVE feed: NVD + CISA KEV, bosqichma-bosqich yangilanish (`cvesync`)
- Frontend: ro'yxatdan o'tish/kirish, domen tasdiqlash, skan natijalari, billing
- To'lov: Free/Pro/Business rejalari, limitlar, Stripe Checkout, mijoz portali, webhook
- Uch til (o'zbek, ingliz, rus) va dark/light rejim
- Admin paneli: rollar, kirish/skan ruxsatlari, qo'lda reja, obunani bekor qilish, audit jurnali
- Xavfsizlik qoidalari testlar bilan: tasdiqlanmagan domen, private IP, boshqa foydalanuvchi ma'lumoti

Keyingi bosqichlar:
- JWT'ni httpOnly cookie'ga o'tkazish, parolni tiklash va e-mail tasdiqlash
- Rejalashtirilgan (muntazam) skanlar va e-mail ogohlantirishlar
- Ishonchli navbat (BLMOVE + qayta urinish), osilib qolgan skanlarni tiklash
- Ko'proq fingerprint manbalari (JS/CSS fayl versiyalari, favicon hash) va xavfsiz tekshiruvlar
- Hisobot (PDF/HTML)
