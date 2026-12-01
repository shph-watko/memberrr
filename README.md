# ormorstore — memberrr

ระบบร้านค้าดิจิทัลพร้อมสมาชิกและตัวแทนจำหน่าย สร้างบน Cloudflare Workers + D1 + R2

## สิ่งที่มีในชุดเริ่มต้น
- Google OAuth เท่านั้น (ไม่มีรหัสผ่าน)
- สมาชิก / โปรไฟล์ / คำสั่งซื้อ / ประวัติ / การแจ้งเตือน
- สินค้า 3 หมวด: แอปพรี, เติมเกมด้วยแอดมิน, ฟอนต์
- QR พร้อมเพย์แบบกำหนดยอด + อัปโหลดสลิป + ตรวจสอบโดยแอดมิน
- ตัวแทน / คูปอง / Tickets / รายงาน / บันทึกกิจกรรม
- ประกาศพร้อม rich text, HTML, plain text, ไฟล์แนบหลายไฟล์, พรีวิว PDF และดาวน์โหลด
- R2 เก็บรูปภาพ สลิป ไฟล์ประกาศ และไฟล์ส่งมอบ
- UI ฟ้าพาสเทล-ครีม ฟอนต์ Noto Sans Thai + Inter แถบเมนูด้านล่าง ไอคอน Lucide และ modal กลางจอ

## โครงสร้าง
- `worker.js` — API, Google OAuth, session, D1/R2, email
- `page.js` — หน้าร้านและหลังบ้าน
- `migrations/0001_init.sql` — schema

## ทรัพยากรที่ใช้
- Worker: `memberrr`
- D1: `memberrr-db`
- R2: `memberrr-assets`

## สำคัญ
ระบบยังไม่พร้อมรับคำสั่งซื้อจริงจนกว่าจะตั้งค่า Google OAuth, OWNER_EMAIL, SESSION_SECRET, PromptPay และ Gmail API ตาม `SETUP.md` และตรวจสอบการทำงานตามรายการตรวจรับ
