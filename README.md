# ⚡ ZeusVPN

مدیر کانفیگ و اشتراک با تم بنفش زئوس — وب (PWA) + آماده برای ساخت APK اندروید.

> ⚠️ ZeusVPN هیچ سروری ارائه نمی‌دهد و خودش تونل VPN نمی‌سازد؛ ابزار **مدیریت، تست و انتقال کانفیگ** است. کانفیگ‌های خودت (`vmess` / `vless` / `trojan` / `ss` / `hysteria2` / `tuic`) یا لینک اشتراکت را وارد می‌کنی و ZeusVPN آن‌ها را مدیریت می‌کند و به کلاینت‌های واقعی (**Happ / V2Box / v2rayNG / Hiddify**) منتقل می‌کند.

## 📲 نصب و اجرا

- **وب (PWA):** [https://matin-mohebi.github.io/zeusvpn/](https://matin-mohebi.github.io/zeusvpn/) — در Chrome اندروید «Add to Home screen» یا دکمه «نصب اپ روی گوشی» را بزن.
- **فایل APK اندروید:** بعد از افزودن فایل workflow (مسیر `.github/workflows/android-apk.yml`)، فایل `ZeusVPN.apk` به‌صورت خودکار ساخته شده و در مسیر زیر منتشر می‌شود:
  [صفحه Releases](https://github.com/Matin-mohebi/zeusvpn/releases/tag/zeusvpn-latest)

## ✨ امکانات (نسخه ۱.۱)

- 🎨 تم بنفش زئوس، راست‌به‌چپ و فارسی، آفلاین‌کار (PWA + Service Worker نسخه ۲)
- 📥 ایمپورت لینک (هر خط یکی یا جداشده با فاصله)، فایل txt، Base64 چندخطی، لینک اشتراک مستقیم و فایل درگ‌اند‌دراپ
- 🧠 پارسر `vmess`، `vless` (همراه Reality: `pbk`/`sid`/`spx` و `flow`)، `trojan`، `ss`، `hysteria2/hy2`، `tuic`
- 📡 **مدیر اشتراک کامل:** نمایش اشتراک‌های ذخیره‌شده، تعداد کانفیگ هر اشتراک، به‌روزرسانی تکی یا گروهی، QR اشتراک و ارسال اشتراک به کلاینت
- 🔒 **حریم خصوصی در دریافت اشتراک:** به‌صورت پیش‌فرض فقط درخواست مستقیم ارسال می‌شود؛ ارسال به پروکسی کمکی CORS فقط با تیک اختیاری و اطلاع کاربر فعال می‌شود
- 📶 تست همزمان (۵ تایی) پاسخ‌دهی سرور + مرتب‌سازی بر اساس پینگ (نکته: پاسخ پورت تضمین اتصال VPN نیست)
- 🚀 ارسال به کلاینت‌ها با کپی خودکار لینک + باز کردن اپ (`Happ`، `V2Box`، `v2rayNG`، `Hiddify`) + QR + اشتراک‌گذاری بومی گوشی
- 🛠 ویرایش نام کانفیگ، خروجی اشتراک Base64 (دانلود و کپی)، خروجی JSON خروجی Xray، **پشتیبان‌گیری و بازیابی** JSON
- 💾 ذخیره‌سازی کامل در حافظه محلی دستگاه (`localStorage`) — هیچ داده‌ای روی سرور ZeusVPN ذخیره نمی‌شود

## 🧱 ساختار پروژه

| مسیر | توضیح |
|---|---|
| `index.html`, `app.js`, `style.css` | کد اصلی وب / PWA |
| `manifest.webmanifest`, `sw.js` | فایل‌های PWA و کش آفلاین |
| `app/src/main/java/.../MainActivity.java` | پوسته اندروید WebView (جاوا خالص، بدون وابستگی اضافه) |
| `.github/workflows/android-apk.yml` | ساخت خودکار APK و انتشار در Releases |

## 🔧 کلاینت‌های اتصال پیشنهادی

| اپ | پلتفرم | لینک |
|---|---|---|
| Happ | Android / iOS / Desktop | [GitHub Releases](https://github.com/Happ-proxy/happ-android/releases) · [happ.su](https://www.happ.su/main) |
| v2rayNG | Android | [GitHub Releases](https://github.com/2dust/v2rayNG/releases) |
| V2Box | Android / iOS | [Google Play](https://play.google.com/store/apps/details?id=dev.hexasoftware.v2box) |
| Hiddify | همه پلتفرم‌ها | [GitHub Releases](https://github.com/hiddify/hiddify-app/releases) |

## امنیت

- هیچ توکن یا رمزی در کد پروژه قرار نداده و نده. اگر قبلاً توکن گیت‌هاب را در جایی به اشتراک گذاشته‌ای، آن را از مسیر **GitHub → Settings → Developer settings → Personal access tokens** باطل کن.
- قوانین محل زندگی‌ات را رعایت کن.
