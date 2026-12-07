// Translations of the scanner's configuration checks, keyed by check id.
// English comes from the API itself (evidence.summary / evidence.fix and the
// finding title), so only Uzbek and Russian are listed here. A missing entry
// falls back to the English text.
import type { Lang } from "./messages";

type Text = { t: string; d: string; f: string };

const uz: Record<string, Text> = {
  "tls.no_https": { t: "HTTPS mavjud emas", d: "Sayt HTTPS orqali ochilmadi. Parollar va cookie'lar tarmoqda ochiq ketadi, ularni o'qish yoki o'zgartirish mumkin.", f: "TLS sertifikat o'rnating (masalan, Let's Encrypt bepul) va saytni HTTPS orqali bering." },
  "tls.cert_expired": { t: "TLS sertifikat muddati o'tgan", d: "Brauzerlar xavfsizlik ogohlantirishini ko'rsatadi, foydalanuvchi saytingizni soxtasidan ajrata olmaydi.", f: "Sertifikatni yangilang va avtomatik yangilashni yoqing." },
  "tls.cert_hostname": { t: "TLS sertifikat domenga mos emas", d: "Sertifikat boshqa nomlar uchun berilgan, brauzer ogohlantiradi.", f: "Shu domenni (va www. ni) o'z ichiga olgan sertifikat oling." },
  "tls.cert_untrusted": { t: "TLS sertifikatga ishonilmaydi", d: "Sertifikat o'zi-imzolangan yoki zanjiri to'liq emas.", f: "Ommaviy CA sertifikatidan foydalaning va to'liq zanjirni (oraliq sertifikatlar bilan) bering." },
  "tls.cert_expiring": { t: "TLS sertifikat muddati tez orada tugaydi", d: "Muddat tugagach, brauzerlar tashrifchilarni ogohlantirish bilan to'xtatadi.", f: "Hozir yangilang va avtomatik yangilash ishlayotganini tekshiring." },
  "tls.legacy_protocol": { t: "Eskirgan TLS versiyalari yoqilgan", d: "Server hali TLS 1.0/1.1 ni qabul qiladi, ularda ma'lum zaifliklar bor.", f: "Server yoki CDN sozlamalarida faqat TLS 1.2 va TLS 1.3 ga ruxsat bering." },
  "tls.no_redirect": { t: "HTTP'dan HTTPS'ga yo'naltirish yo'q", d: "Manzilni https:// siz yozgan foydalanuvchi shifrlanmagan ulanishda qoladi.", f: "Barcha http:// so'rovlarni 301 bilan https:// ga yo'naltiring (va HSTS yoqing)." },
  "hdr.csp_missing": { t: "Content-Security-Policy sarlavhasi yo'q", d: "CSP bo'lmasa, sahifaga kiritilgan har qanday skript (XSS) sahifa va foydalanuvchi sessiyasiga to'liq kirish oladi.", f: "Skriptlarni faqat o'z manbangizdan ruxsat beradigan CSP qo'shing, masalan: default-src 'self'; frame-ancestors 'self'. Avval Content-Security-Policy-Report-Only bilan sinang." },
  "hdr.csp_weak": { t: "Content-Security-Policy zaif", d: "Siyosat inline/eval skriptlarga yoki istalgan manbaga ruxsat beradi, XSS'dan deyarli himoya qilmaydi.", f: "script-src dan 'unsafe-inline'/'unsafe-eval' va * ni olib tashlang; inline skriptlar uchun nonce yoki hash ishlating." },
  "hdr.hsts_missing": { t: "HSTS (Strict-Transport-Security) sarlavhasi yo'q", d: "Brauzer avval oddiy HTTP orqali ulanishi mumkin; ochiq Wi-Fi'da SSL-stripping hujumiga yo'l ochiladi.", f: "Strict-Transport-Security: max-age=31536000; includeSubDomains yuboring." },
  "hdr.hsts_short": { t: "HSTS max-age juda qisqa", d: "Qisqa muddat brauzer HTTPS qoidasini tez unutishini anglatadi.", f: "max-age kamida 15552000 (180 kun), tavsiya: 31536000 (1 yil)." },
  "hdr.xfo_missing": { t: "Clickjacking himoyasi yo'q", d: "X-Frame-Options ham, CSP frame-ancestors ham yo'q: boshqa sayt sahifangizni yashirin freymga joylab, foydalanuvchini aldab bosishga majburlashi mumkin.", f: "X-Frame-Options: DENY (yoki SAMEORIGIN) yoki CSP frame-ancestors 'self' yuboring." },
  "hdr.xcto_missing": { t: "X-Content-Type-Options: nosniff yo'q", d: "Brauzer fayl turini taxmin qilib, yuklangan faylni skript sifatida ishga tushirishi mumkin.", f: "Barcha javoblarda X-Content-Type-Options: nosniff yuboring." },
  "hdr.referrer_missing": { t: "Referrer-Policy yo'q yoki juda ochiq", d: "To'liq URL'lar (token yoki shaxsiy ma'lumot bo'lishi mumkin) Referer orqali boshqa saytlarga ketadi.", f: "Referrer-Policy: strict-origin-when-cross-origin (yoki no-referrer) yuboring." },
  "hdr.permissions_missing": { t: "Permissions-Policy sarlavhasi yo'q", d: "Kamera, mikrofon, geolokatsiya kabi brauzer imkoniyatlari aniq cheklanmagan.", f: "Permissions-Policy: camera=(), microphone=(), geolocation=() yuboring (faqat kerakligiga ruxsat bering)." },
  "cookie.no_secure": { t: "Secure bayrog'isiz cookie'lar", d: "Bu cookie'lar oddiy HTTP orqali yuborilib, ushlab olinishi mumkin.", f: "Har bir cookie'ga Secure atributini qo'ying." },
  "cookie.no_httponly": { t: "Sessiya cookie'larini JavaScript o'qiy oladi (HttpOnly yo'q)", d: "Saytda XSS bo'lsa, skript sessiya cookie'larini o'g'irlashi mumkin.", f: "Sessiya va autentifikatsiya cookie'lariga HttpOnly qo'ying." },
  "cookie.no_samesite": { t: "SameSite atributisiz cookie'lar", d: "SameSite bo'lmasa, cookie'lar ba'zi saytlararo so'rovlarda ham yuboriladi, bu CSRF hujumlariga yordam beradi.", f: "SameSite=Lax (yoki Strict) qo'ying; faqat zarur joyda SameSite=None; Secure." },
  "disc.server_version": { t: "Server sarlavhasi dastur versiyasini oshkor qiladi", d: "Hujumchi aynan shu versiyaning ma'lum zaifliklarini qidirishi mumkin.", f: "Versiyani yashiring (nginx: server_tokens off; Apache: ServerTokens Prod)." },
  "disc.tech_headers": { t: "Sarlavhalar texnologiya stekini oshkor qiladi", d: "Bu sarlavhalar hujumchiga qaysi freymvork va versiyani nishonga olishni aytadi.", f: "Ularni o'chiring (Next.js: next.config'da poweredByHeader: false; Express: app.disable('x-powered-by'); PHP: expose_php = Off)." },
  "disc.debug_error": { t: "Xato sahifalari debug ma'lumotini ko'rsatadi", d: "Stack trace yoki debug chiqishi kod yo'llari, versiyalar va ba'zan maxfiy ma'lumotlarni oshkor qiladi.", f: "Productionda debug rejimini o'chiring va umumiy xato sahifasini ko'rsating." },
  "disc.error_banner": { t: "Standart xato sahifasi server versiyasini ko'rsatadi", d: "O'rnatilgan xato sahifasi server nomi va versiyasini chiqaradi.", f: "O'z xato sahifalaringizni ishlating va server versiyasini yashiring." },
  "cors.reflect_credentials": { t: "CORS istalgan manbaga credentials bilan ishonadi", d: "Har qanday sayt tizimga kirgan foydalanuvchi nomidan saytingizning autentifikatsiyali javoblarini o'qiy oladi.", f: "Faqat ishonchli manbalar ro'yxatiga ruxsat bering; Origin'ni Allow-Credentials: true bilan birga hech qachon qaytarmang." },
  "cors.reflect": { t: "CORS istalgan manbani qaytaradi", d: "Har qanday sayt foydalanuvchi brauzerida saytingiz javoblarini o'qiy oladi.", f: "Access-Control-Allow-Origin ni faqat ishonchli manbalar ro'yxati uchun qaytaring." },
  "expo.dir_listing": { t: "Papka ro'yxati (directory listing) yoqilgan", d: "Har kim shu papkadagi fayllarni, hatto havola berilmaganlarini ham ko'ra oladi.", f: "Avto-indeksni o'chiring (nginx: autoindex off; Apache: Options -Indexes)." },
  "expo.git": { t: "Git repozitoriyasi ochiq", d: ".git papkasini yuklab olish mumkin: bu butun manba kodi va tarixini (ko'pincha parol va API kalitlari bilan) oshkor qiladi.", f: "Web-serverda /.git ga kirishni bloklang va .git ni deploy qilmang. Repozitoriyadagi barcha maxfiy kalitlarni almashtiring." },
  "expo.env": { t: "Muhit fayli (.env) ochiq", d: ".env faylida odatda baza parollari, API kalitlari va maxfiy kalitlar bo'ladi.", f: "Faylni ommaviy papkadan olib tashlang, /.env* ni bloklang va undagi barcha maxfiy kalitlarni almashtiring." },
  "expo.backup": { t: "Zaxira nusxa yoki baza dump'ini yuklab olish mumkin", d: "Zaxira arxivi yoki SQL dump ochiq: unda manba kodi, foydalanuvchi ma'lumotlari va parollar bo'lishi mumkin.", f: "Zaxiralarni web-root'dan o'chiring va ommaviy bo'lmagan joyda saqlang." },
  "expo.config_backup": { t: "Konfiguratsiya fayli yoki uning zaxirasi o'qiladi", d: "Konfiguratsiya zaxirasi oddiy matn sifatida beriladi va baza parollarini oshkor qilishi mumkin.", f: "Zaxira nusxalarni o'chiring, .bak, ~, .save kengaytmalarini bloklang va oshkor bo'lgan parollarni almashtiring." },
  "expo.phpinfo": { t: "phpinfo() sahifasi ochiq", d: "U PHP versiyasi, modullar, yo'llar va muhit o'zgaruvchilarini ko'rsatadi.", f: "phpinfo faylini serverdan o'chiring." },
  "expo.server_status": { t: "Apache server-status sahifasi ochiq", d: "Unda jonli so'rovlar, mijoz IP'lari va ichki URL'lar ko'rinadi.", f: "/server-status ni faqat localhost uchun cheklang yoki mod_status ni o'chiring." },
  "expo.phpmyadmin": { t: "phpMyAdmin internetdan ochiladi", d: "Baza boshqaruv paneli parol taxmin qilish va eksploitlar uchun tez-tez nishon bo'ladi.", f: "IP/VPN bilan cheklang yoki ommaviy serverdan olib tashlang." },
  "expo.ds_store": { t: ".DS_Store fayli ochiq", d: "Bu macOS fayli papkadagi fayllar nomini, yashirinlarini ham, ko'rsatadi.", f: ".DS_Store fayllarini serverdan o'chiring va bloklang." },
  "expo.admin_login": { t: "Admin/kirish sahifasi ochiq", d: "Ommaviy kirish sahifalari parol taxmin qilish hujumlarini jalb qiladi.", f: "Kuchli parol, 2FA va so'rov cheklovidan foydalaning; iloji bo'lsa admin panelni IP yoki VPN bilan cheklang." },
  "info.security_txt": { t: "security.txt fayli yo'q", d: "Xavfsizlik tadqiqotchilari sizga zaiflik haqida xabar berish yo'lini topa olmaydi.", f: "/.well-known/security.txt faylini kamida Contact: qatori bilan joylang (securitytxt.org)." },
};

const ru: Record<string, Text> = {
  "tls.no_https": { t: "HTTPS недоступен", d: "Сайт не открылся по HTTPS. Пароли и cookie передаются открыто, их можно прочитать или подменить.", f: "Установите TLS-сертификат (например, бесплатный Let's Encrypt) и отдавайте сайт по HTTPS." },
  "tls.cert_expired": { t: "Срок TLS-сертификата истёк", d: "Браузеры показывают предупреждение, и посетитель не может отличить ваш сайт от поддельного.", f: "Обновите сертификат и включите автопродление." },
  "tls.cert_hostname": { t: "TLS-сертификат не соответствует домену", d: "Сертификат выдан на другие имена, браузер предупреждает посетителей.", f: "Выпустите сертификат, включающий этот домен (и www., если используется)." },
  "tls.cert_untrusted": { t: "TLS-сертификату не доверяют", d: "Сертификат самоподписанный или цепочка неполная.", f: "Используйте сертификат публичного CA и отдавайте полную цепочку (с промежуточными)." },
  "tls.cert_expiring": { t: "TLS-сертификат скоро истекает", d: "После истечения браузеры будут блокировать посетителей предупреждением.", f: "Обновите сейчас и проверьте, что автопродление работает." },
  "tls.legacy_protocol": { t: "Включены устаревшие версии TLS", d: "Сервер всё ещё принимает TLS 1.0/1.1 с известными уязвимостями.", f: "Разрешите только TLS 1.2 и TLS 1.3 в настройках сервера или CDN." },
  "tls.no_redirect": { t: "Нет перенаправления с HTTP на HTTPS", d: "Посетитель, набравший адрес без https://, остаётся на незашифрованном соединении.", f: "Перенаправляйте все http:// запросы на https:// с кодом 301 (и включите HSTS)." },
  "hdr.csp_missing": { t: "Нет заголовка Content-Security-Policy", d: "Без CSP любой внедрённый скрипт (XSS) получает полный доступ к странице и сессиям пользователей.", f: "Добавьте CSP, разрешающую скрипты только с вашего источника, например: default-src 'self'; frame-ancestors 'self'. Начните с Content-Security-Policy-Report-Only." },
  "hdr.csp_weak": { t: "Content-Security-Policy слабая", d: "Политика разрешает inline/eval-скрипты или любые источники и почти не защищает от XSS.", f: "Уберите 'unsafe-inline'/'unsafe-eval' и * из script-src; для inline-скриптов используйте nonce или hash." },
  "hdr.hsts_missing": { t: "Нет заголовка HSTS (Strict-Transport-Security)", d: "Браузер может сначала подключиться по HTTP, что открывает SSL-stripping в публичных Wi-Fi.", f: "Отправляйте Strict-Transport-Security: max-age=31536000; includeSubDomains" },
  "hdr.hsts_short": { t: "Слишком короткий max-age у HSTS", d: "Браузеры быстро «забывают» правило только-HTTPS.", f: "max-age не менее 15552000 (180 дней), рекомендуется 31536000 (1 год)." },
  "hdr.xfo_missing": { t: "Нет защиты от clickjacking", d: "Нет ни X-Frame-Options, ни CSP frame-ancestors: чужой сайт может встроить ваши страницы в скрытый фрейм и обманом заставить кликнуть.", f: "Отправляйте X-Frame-Options: DENY (или SAMEORIGIN) либо CSP frame-ancestors 'self'." },
  "hdr.xcto_missing": { t: "Нет X-Content-Type-Options: nosniff", d: "Браузер может угадывать тип и выполнить загруженный файл как скрипт.", f: "Отправляйте X-Content-Type-Options: nosniff во всех ответах." },
  "hdr.referrer_missing": { t: "Referrer-Policy отсутствует или слишком открыта", d: "Полные URL (могут содержать токены или личные данные) уходят на другие сайты в заголовке Referer.", f: "Отправляйте Referrer-Policy: strict-origin-when-cross-origin (или no-referrer)." },
  "hdr.permissions_missing": { t: "Нет заголовка Permissions-Policy", d: "Возможности браузера (камера, микрофон, геолокация) явно не ограничены.", f: "Отправляйте Permissions-Policy: camera=(), microphone=(), geolocation=() (разрешайте только нужное)." },
  "cookie.no_secure": { t: "Cookie без флага Secure", d: "Эти cookie могут передаваться по HTTP и быть перехвачены.", f: "Установите атрибут Secure для всех cookie." },
  "cookie.no_httponly": { t: "Сессионные cookie доступны JavaScript (нет HttpOnly)", d: "При наличии XSS скрипт может украсть сессионные cookie.", f: "Установите HttpOnly для cookie сессии и аутентификации." },
  "cookie.no_samesite": { t: "Cookie без атрибута SameSite", d: "Без SameSite cookie отправляются при некоторых межсайтовых запросах, что помогает CSRF-атакам.", f: "Установите SameSite=Lax (или Strict); SameSite=None; Secure только где это необходимо." },
  "disc.server_version": { t: "Заголовок Server раскрывает версию ПО", d: "Атакующий может найти известные уязвимости именно этой версии.", f: "Скройте версию (nginx: server_tokens off; Apache: ServerTokens Prod)." },
  "disc.tech_headers": { t: "Заголовки раскрывают технологический стек", d: "Эти заголовки подсказывают атакующему, какой фреймворк и версию атаковать.", f: "Отключите их (Next.js: poweredByHeader: false в next.config; Express: app.disable('x-powered-by'); PHP: expose_php = Off)." },
  "disc.debug_error": { t: "Страницы ошибок показывают отладочную информацию", d: "Stack trace и отладочный вывод раскрывают пути, версии, иногда секреты.", f: "Отключите режим отладки в продакшене и показывайте общую страницу ошибки." },
  "disc.error_banner": { t: "Стандартная страница ошибки показывает версию сервера", d: "Встроенная страница ошибки выводит имя и версию сервера.", f: "Используйте свои страницы ошибок и скройте версию сервера." },
  "cors.reflect_credentials": { t: "CORS доверяет любому источнику с credentials", d: "Любой сайт может читать авторизованные ответы вашего сайта от имени вошедшего пользователя.", f: "Разрешайте только фиксированный список доверенных источников; никогда не отражайте Origin вместе с Allow-Credentials: true." },
  "cors.reflect": { t: "CORS отражает произвольные источники", d: "Любой сайт может читать ответы вашего сайта в браузере посетителя.", f: "Возвращайте Access-Control-Allow-Origin только для списка доверенных источников." },
  "expo.dir_listing": { t: "Включён листинг каталогов", d: "Любой может просматривать файлы папки, даже те, на которые нет ссылок.", f: "Отключите автоиндекс (nginx: autoindex off; Apache: Options -Indexes)." },
  "expo.git": { t: "Git-репозиторий доступен публично", d: "Папку .git можно скачать: это раскрывает весь исходный код и историю (часто с паролями и API-ключами).", f: "Заблокируйте /.git на веб-сервере и не деплойте .git. Смените все секреты из репозитория." },
  "expo.env": { t: "Файл окружения (.env) доступен публично", d: "В .env обычно хранятся пароли БД, API-ключи и секретные ключи.", f: "Уберите файл из публичной папки, заблокируйте /.env* и смените все секреты из него." },
  "expo.backup": { t: "Можно скачать резервную копию или дамп БД", d: "Архив или SQL-дамп доступен публично и может содержать код, данные пользователей и пароли.", f: "Удалите резервные копии из web-root и храните их вне публичной папки." },
  "expo.config_backup": { t: "Читается файл конфигурации или его копия", d: "Копия конфигурации отдаётся как текст и может раскрыть пароли БД.", f: "Удалите копии, заблокируйте расширения .bak, ~, .save и смените раскрытые пароли." },
  "expo.phpinfo": { t: "Страница phpinfo() доступна публично", d: "Она показывает версию PHP, модули, пути и переменные окружения.", f: "Удалите файл phpinfo с сервера." },
  "expo.server_status": { t: "Страница Apache server-status доступна публично", d: "Видны текущие запросы, IP клиентов и внутренние URL.", f: "Ограничьте /server-status localhost'ом или отключите mod_status." },
  "expo.phpmyadmin": { t: "phpMyAdmin доступен из интернета", d: "Панель управления БД — частая цель подбора паролей и эксплойтов.", f: "Ограничьте доступ по IP/VPN или уберите с публичного сервера." },
  "expo.ds_store": { t: "Файл .DS_Store доступен публично", d: "Этот файл macOS раскрывает имена файлов в папке, включая скрытые.", f: "Удалите .DS_Store с сервера и заблокируйте их." },
  "expo.admin_login": { t: "Страница входа/админки доступна публично", d: "Публичные страницы входа привлекают атаки подбора паролей.", f: "Используйте сильные пароли, 2FA и ограничение попыток; по возможности ограничьте админку по IP или VPN." },
  "info.security_txt": { t: "Нет файла security.txt", d: "Исследователи безопасности не знают, как сообщить вам об уязвимости.", f: "Разместите /.well-known/security.txt хотя бы со строкой Contact: (securitytxt.org)." },
};

const tables: Partial<Record<Lang, Record<string, Text>>> = { uz, ru };

export function checkText(lang: Lang, check: string): Text | undefined {
  return tables[lang]?.[check];
}
