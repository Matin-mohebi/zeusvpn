# ⚡ ZeusVPN v2

کلاینت واقعی VPN/پروکسی با هسته‌ی **sing-box** و تم **بنفش و سرمه‌ای** — مثل V2Box و Hiddify،
برای **ویندوز، مک، اندروید و لینوکس**، با رابط فارسی راست‌چین.

> ⚠️ ZeusVPN هیچ سروری ارائه نمی‌دهد. کانفیگ یا لینک اشتراک خودت را وارد می‌کنی و اپ با همان وصل می‌شود.
> همه‌ی داده‌ها فقط روی دستگاه خودت ذخیره می‌شوند.

## 🎨 ظاهر جدید

پس‌زمینه‌ی سرمه‌ای عمیق، لهجه‌ها و گرادیان بنفش/ارغوانی، کارت‌های شیشه‌ای، دکمه‌ی اتصال بزرگ و
نورانی با وضعیت واضح متصل/قطع، نمودار زنده‌ی ترافیک، کارت‌های سرور و اشتراک پولیش‌شده و آیکون
جدید بنفش‌ـ‌سرمه‌ای در همه‌ی پلتفرم‌ها.

## ⬇️ دانلود

از صفحه‌ی [Releases](https://github.com/Matin-mohebi/zeusvpn/releases/latest):

| پلتفرم | فایل | نصب |
|---|---|---|
| Windows x64 | `ZeusVPN-2.0.0-windows-x64.exe` | نصب‌کننده NSIS |
| macOS (Apple Silicon) | `ZeusVPN-2.0.0-macos-arm64.dmg` | DMG |
| macOS (Intel) | `ZeusVPN-2.0.0-macos-x64.dmg` | DMG |
| Linux x64 | `ZeusVPN-2.0.0-linux-x64.AppImage` / `.deb` | AppImage یا بسته دبیان |
| Android | `ZeusVPN-2.0.0-android.apk` | نصب مستقیم APK (امضای debug) |
| Web (PWA) | `zeusvpn-web.zip` | فقط مدیریت کانفیگ (بدون تونل) |

فایل‌ها امضای تجاری ندارند: در ویندوز اگر SmartScreen هشدار داد **More info → Run anyway**،
و در مک روی اپ راست‌کلیک و **Open** را بزن. صحت دانلود را با `SHA256SUMS.txt` بررسی کن.

نسخه‌ی وب (PWA): [matin-mohebi.github.io/zeusvpn](https://matin-mohebi.github.io/zeusvpn/) —
در مرورگر فقط مدیریت کانفیگ است؛ برای اتصال واقعی نسخه‌ی نصبی را نصب کن.

## ✨ امکانات

- ⚡ **اتصال واقعی** با هسته‌ی رسمی sing-box (نسخه‌ی پین‌شده، با بررسی SHA-256 هنگام ساخت)
- 🔌 پروتکل‌ها: `vless` (با Reality و Vision)، `vmess`، `trojan`، `shadowsocks`، `hysteria2`، `tuic`
  با ترنسپورت‌های WebSocket / gRPC / HTTPUpgrade و TLS/uTLS
- 📡 مدیر اشتراک کامل: ایمپورت لینک/فایل/Base64/اشتراک، به‌روزرسانی خودکار زمان‌بندی‌شده، QR
- 🎯 انتخاب سرور، انتخاب خودکار سریع‌ترین (urltest)، تست پینگ و مرتب‌سازی بر اساس سرعت
- 🧭 حالت‌های اتصال دسکتاپ: **پروکسی سیستمی** (بدون نیاز به دسترسی مدیر، با بازگردانی تنظیمات قبلی)
  و **TUN** (همه‌ی ترافیک؛ نیازمند دسترسی مدیر/root)
- 📱 **اندروید: تونل واقعی VPN** با `VpnService` و هسته‌ی sing-box به‌صورت libbox — همه‌ی ترافیک
  گوشی از تونل عبور می‌کند، با اعلان ثابت و دکمه‌ی «قطع اتصال» در نوار اعلان
- 🛣 مسیریابی: قانون‌محور (دامنه‌های `.ir` و شبکه‌ی محلی مستقیم)، سراسری، یا مستقیم
- 📊 ترافیک زنده (سرعت دانلود/آپلود، مجموع مصرف، مدت اتصال، نمودار) و لاگ هسته
- 🖥 تری سیستم (دسکتاپ)، اجرای خودکار با سیستم، بازیابی پروکسی سیستمی بعد از کرش
- 💾 پشتیبان‌گیری/بازیابی JSON، خروجی اشتراک Base64 و کانفیگ sing-box، ارسال به Happ/V2Box/v2rayNG/Hiddify
- 🔒 حریم خصوصی: کانفیگ‌ها فقط در حافظه‌ی محلی دستگاه؛ دریافت اشتراک مستقیم است و پروکسی کمکی CORS فقط با تیک اختیاری تو فعال می‌شود

## 🚀 استفاده

1. نسخه‌ی سیستم خودت را نصب کن.
2. لینک کانفیگ یا اشتراک را در بخش «افزودن کانفیگ» بچسبان.
3. سرور را انتخاب کن و دکمه‌ی بزرگ ⚡ **اتصال** را بزن.
4. دسکتاپ: حالت «پروکسی سیستمی» برای بیشتر اپ‌ها کافی است؛ «TUN» همه‌ی ترافیک را عبور می‌دهد
   و در ویندوز درخواست دسترسی مدیر می‌کند، در مک/لینوکس باید اپ با دسترسی root اجرا شود
   (لینوکس: یا `sudo` یا `sudo setcap cap_net_admin+ep` روی باینری sing-box داخل بسته).
5. اندروید: اولین اتصال، پنجره‌ی مجوز VPN خود اندروید را نشان می‌دهد؛ تأییدش کن تا تونل
   ساخته شود. تا وقتی متصلی، یک اعلان ثابت با دکمه‌ی «قطع اتصال» در نوار اعلان می‌ماند و
   آیکون VPN اندروید هم بالای صفحه دیده می‌شود. در اندروید حالت پروکسی سیستمی وجود ندارد؛
   اتصال همیشه تونل TUN است.

## 🧱 ساخت از سورس

```bash
node --test tests/core.test.js          # تست هسته مشترک

cd desktop && npm install
npm run fetch-core                      # دانلود sing-box پین‌شده + بررسی SHA-256
npm start                               # اجرای توسعه
npm run dist:win                        # یا dist:mac:arm64 / dist:mac:x64 / dist:linux

# APK اندروید (نیازمند Go 1.23+، JDK 17 و Android SDK/NDK):
bash scripts/build-libbox.sh            # ساخت libbox.aar از سورس پین‌شده sing-box v1.12.12
bash scripts/prepare-android-assets.sh  # کپی رابط وب داخل اپ
gradle assembleDebug                    # APK با امضای debug
```

فایل `libbox.aar` در ریپو کامیت نمی‌شود؛ در GitHub Actions از سورس پین‌شده‌ی sing-box
ساخته و کش می‌شود. APK منتشرشده امضای debug دارد (امضای تجاری ندارد)، پس اندروید هنگام
نصب هشدار «منبع ناشناس» می‌دهد و برای به‌روزرسانی باید همان امضا حفظ شود.

ساخت همه‌ی نسخه‌ها در GitHub Actions است: ورک‌فلوی **Release** با تگ `v*` فایل‌های
ویندوز، مک (arm64 و x64)، لینوکس، اندروید و وب را همراه `SHA256SUMS.txt` منتشر می‌کند.

### معماری

| مسیر | توضیح |
|---|---|
| `core.js` | پارسر لینک‌های اشتراک‌گذاری + تولید کانفیگ sing-box (مشترک همه‌ی پلتفرم‌ها، با تست) |
| `index.html` / `app.js` / `style.css` | رابط کاربری فارسی بنفش‌ـ‌سرمه‌ای (وب، دسکتاپ، اندروید) |
| `desktop/` | اپ Electron: نظارت بر هسته‌ی sing-box، پروکسی سیستمی، TUN، تری، ترافیک از Clash API |
| `app/` | اپ اندروید: WebView + پل بومی + سرویس VPN واقعی (`VpnService` + libbox) |
| `scripts/build-libbox.sh` | ساخت `libbox.aar` از سورس پین‌شده‌ی sing-box برای اندروید |
| `tests/` | تست‌های واحد هسته با `node --test` |

پل بومی رابط کاربری `window.ZeusNative` است: `connect / disconnect / status / onLog / onTraffic`.
در اندروید همین پل روی `ZeusNativeAndroid` (JavascriptInterface) سوار است و وضعیت «متصل» فقط
بعد از شروع واقعی تونل نشان داده می‌شود.

> ℹ️ نکته‌ی صادقانه: پیاده‌سازی تونل اندروید کامل است و در CI ساخته می‌شود، اما هنوز روی
> گوشی واقعی تست نشده است؛ اگر مشکلی دیدی، لاگ داخل اپ را بفرست.

## 📄 مجوز و نسبت‌دادن

ZeusVPN باینری رسمی و دست‌نخورده‌ی [sing-box](https://github.com/SagerNet/sing-box) از SagerNet را
همراه دارد که تحت **GPL-3.0-or-later** منتشر شده است؛ جزئیات در
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). به همین دلیل نسخه‌های دسکتاپ ZeusVPN نیز
تحت GPL-3.0-or-later توزیع می‌شوند. قوانین محل زندگی‌ات را رعایت کن.

---

## English summary

ZeusVPN v2 is a real sing-box client (bring your own config/subscription — no servers
provided) with a purple + navy Persian RTL UI for Windows, macOS, Android and Linux.
Desktop builds bundle the pinned official sing-box binary (SHA-256 verified at build
time), supervise it, and offer system-proxy mode (with previous-settings restore) and
TUN mode (admin/root required). Protocols: VLESS+Reality/Vision, VMess, Trojan,
Shadowsocks, Hysteria2, TUIC over WS/gRPC/HTTPUpgrade with TLS/uTLS. Routing modes:
rule (Iran/local direct), global, direct. Live traffic, logs, tray, subscription
auto-update, backup/restore. Android is a real VPN client too: VpnService TUN tunnel
running the sing-box libbox core (built in CI from the pinned v1.12.12 source, cached;
APK is debug-signed), with first-connect system consent and a persistent notification
with a Disconnect action. The Android tunnel has not yet been tested on a real device.
Installers are unsigned (SmartScreen/Gatekeeper prompts
expected). See the Persian sections above for downloads and build instructions.
