# موقع Billel ECU Flash LLC لطلبات ملفات ECU

## 1) التشغيل على جهازك للتجربة
    npm install
    ADMIN_PASSWORD="كلمة-سر-قوية" npm start
افتح http://localhost:3000 (الموقع) و http://localhost:3000/admin (لوحة الطلبات).

## 2) التعديل
عدّل `public/config.js`: الاسم، رقم واتساب (صيغة دولية مثل 213555123456)، روابط إنستغرام وتيك توك.

## 3) النشر (مثال: Render.com)
1. ارفع المجلد إلى GitHub (مستودع Private).
2. في Render: New > Web Service > اختر المستودع. Build: `npm install`، Start: `npm start`.
3. Environment: `ADMIN_PASSWORD` (قوية)، `SITE_URL=https://yourdomain.com`، `FORCE_HTTPS=1`، `DATA_DIR=/data`.
4. أضف Disk (Persistent) واجعل Mount Path = `/data`. بدونه تضيع الملفات والطلبات عند كل إعادة تشغيل.
5. من Settings > Custom Domains أضف نطاقك. شهادة HTTPS تُفعَّل تلقائياً.

## 4) جوجل
سجّل نطاقك في https://search.google.com/search-console ثم أرسل `https://yourdomain.com/sitemap.xml`.
الظهور يحتاج أياماً إلى أسابيع. أضف رابط الموقع في بايو إنستغرام وتيك توك وواتساب Business.

## ملاحظات
- البيانات في `DATA_DIR` (orders.json + uploads). خذ نسخة احتياطية منه بانتظام.
- لوحة الإدارة محمية بكلمة سر وكوكي HttpOnly. لا تشارك كلمة السر.

## لوحة المدير
الرابط: `https://yourdomain.com/admin` (ادخل بكلمة `ADMIN_PASSWORD`). منها: تشوف الطلبات، تنزّل ملف الزبون، ترفع الملف المصلَّح، وتضيف طلباً بنفسك بزر «+ طلب جديد».

## زر «الطلبات» للمدير
في الموقع نفسه: اضغط 5 مرات متتابعة على اسم الموقع في الأعلى (أو Ctrl+Shift+A على الكمبيوتر) فتظهر نافذة كلمة السر. بعد الدخول يظهر زر «الطلبات» في الزاوية على هذا الجهاز لمدة 30 يوماً ولا يراه أحد غيرك. للإخفاء اضغط «خروج» داخل اللوحة.

## مربع المدير (محدَّث)
افتراضياً يظهر مربع صغير «المدير» في زاوية الموقع: تضغط عليه، تكتب كلمة السر، فتدخل اللوحة مباشرة. الزبون يرى المربع لكنه لا يدخل بدون كلمة السر. بعد دخولك يصير المربع «الطلبات» مع عدد الطلبات الجديدة.
إن أردت أن لا يراه الزبائن إطلاقاً، غيّر `adminBox` إلى `'hidden'` في `public/config.js`، وادخل مرة واحدة من `/admin`، فيظهر لك الزر على جهازك فقط.

## الدفع بالبطاقة عبر Stripe
الزبون يضغط «ادفع بالبطاقة» في صفحة تتبّع الطلب، يدفع في صفحة Stripe، ثم يرجع للموقع فيُفتح له تحميل الملف. بيانات البطاقة لا تمر على موقعك.

### التجربة على جهازك (بدون أموال حقيقية)
1. انسخ `.env.example` باسم `.env`، واكتب فيه `ADMIN_PASSWORD` (8 أحرف على الأقل).
2. من https://dashboard.stripe.com في وضع التجربة (Test mode / Sandbox) انسخ Secret key الذي يبدأ بـ `sk_test_` وضعه في `STRIPE_SECRET_KEY`.
3. شغّل `npm install` ثم `npm start` (يلزم Node 20.12 أو أحدث لقراءة `.env`).
4. من `/admin` أضف طلباً واحفظ له سعراً، ثم افتح رقمه في الموقع وادفع ببطاقة التجربة `4242 4242 4242 4242`، أي تاريخ مستقبلي وأي CVC.

### التشغيل الحقيقي
1. فعّل حساب Stripe، وضع في الاستضافة (Environment) المفتاح `sk_live_...` في `STRIPE_SECRET_KEY`، و `CURRENCY` (USD أو EUR).
2. تأكد أن `SITE_URL` هو رابط موقعك الحقيقي، لأن الزبون يرجع إليه بعد الدفع.
3. في Stripe أضف Webhook على `https://yourdomain.com/api/stripe/webhook` للحدثين `checkout.session.completed` و `checkout.session.async_payment_succeeded`، وضع Signing secret (`whsec_...`) في `STRIPE_WEBHOOK_SECRET`. هكذا يُسجَّل الدفع حتى لو أغلق الزبون الصفحة قبل الرجوع.

- لا ترسل `.env` ولا المفتاح السري لأي أحد.
- إرجاع المال (Refund) يتم من لوحة Stripe، ولا يغيّر حالة الطلب في الموقع.
- إن تركت `STRIPE_SECRET_KEY` فارغاً لا يظهر زر البطاقة.
