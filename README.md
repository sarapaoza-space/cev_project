# Security CVE Advisory Portal

ศูนย์รวมเว็บตรวจสอบช่องโหว่ (High / Critical CVE), ตาราง EOL/EOS และคู่มือวางแผนอัปเกรดสำหรับ:
- **Check Point** (`/checkpoint/`) — Quantum Gateway, Management, Spark, Harmony
- **Fortinet / FortiOS** (`/fortios/` และ `/fortios/lifecycle.html`) — FortiGate, FortiAnalyzer, FortiManager, FortiProxy
- **Palo Alto Networks** (`/palo/` และ `/palo/upgrade.html`) — PAN-OS, Panorama, GlobalProtect

รองรับการรันแบบรวมศูนย์ผ่าน `server.py` (Python 3 ล้วน ไม่ต้องลงไลบรารีเสริม) และรองรับปุ่ม **Update / Stop** บนหน้าเว็บทั้งบน **Ubuntu Cloud** (ผ่าน PowerShell 7 `pwsh`) และ **Windows**

---

## 1. นำโปรเจกต์ขึ้น GitHub (จากเครื่อง Windows)

### วิธีที่ 1: ใช้ GitHub Desktop (ง่ายที่สุด)
1. ติดตั้ง [GitHub Desktop](https://desktop.github.com/) แล้ว Sign in
2. กด **File → Add local repository...** เลือกโฟลเดอร์โปรเจกต์นี้ (หากยังไม่เป็น Git ให้กด **create a repository**)
3. กด **Commit to main** แล้วกด **Publish repository** (แนะนำเลือก **Private** หากใช้ในองค์กร)

### วิธีที่ 2: ใช้ Git ผ่าน PowerShell
```powershell
# ติดตั้ง Git (ถ้ายังไม่มี) แล้วเปิด PowerShell ใหม่
winget install --id Git.Git -e

# สร้าง Repository เปล่าบน https://github.com/new แล้วรันในโฟลเดอร์โปรเจกต์:
git config --global user.name "Your Name"
git config --global user.email "your-email@example.com"

git init
git add .
git commit -m "Initial commit: Security CVE Advisory Portal"
git branch -M main
git remote add origin https://github.com/<username>/<repo-name>.git
git push -u origin main
```

---

## 2. ติดตั้งและเปิดใช้งานบน Ubuntu Cloud (22.04 / 24.04)

SSH เข้าเครื่อง Ubuntu Cloud แล้วรันคำสั่ง:

```bash
# 1. Clone โปรเจกต์จาก GitHub ลง /opt/cve-portal
sudo apt update && sudo apt install -y git
sudo git clone https://github.com/<username>/<repo-name>.git /opt/cve-portal

# 2. รันสคริปต์ติดตั้งอัตโนมัติ (ลง Nginx + PowerShell 7 + systemd service)
cd /opt/cve-portal
sudo bash deploy/install-ubuntu.sh
```

> **อย่าลืม!** เปิด **Port 80 (HTTP)** และ **Port 443 (HTTPS)** ใน Security Group / Firewall ของ Cloud Provider (AWS, GCP, Azure, DigitalOcean ฯลฯ)

จากนั้นเปิดเบราว์เซอร์ไปที่ `http://<IP-หรือ-Domain>/` ได้เลยครับ

---

## 3. ตั้งค่าความปลอดภัย (แนะนำอย่างยิ่งเมื่อเปิดออกข้างนอก)

### ล็อกรหัสผ่านเข้าเว็บ (Nginx Basic Auth)
เพื่อไม่ให้บุคคลภายนอกเข้าดูหรือมากดปุ่ม Update ได้:
```bash
sudo htpasswd -c /etc/nginx/.htpasswd_cve admin
sudo nano /etc/nginx/sites-available/cve-portal
# เอาเครื่องหมาย # หน้า auth_basic และ auth_basic_user_file ออก
sudo nginx -t && sudo systemctl reload nginx
```

### เปิดใช้งาน HTTPS ฟรี (กรณีมี Domain)
```bash
sudo apt install -y certbot python3-certbot-nginx
sudo certbot --nginx -d cve.yourdomain.com
```

---

## 4. คำสั่งดูแลระบบบน Ubuntu

```bash
# ดูสถานะ Service
sudo systemctl status cve-portal

# ดู Log แบบ Real-time
sudo journalctl -u cve-portal -f

# อัปเดตโค้ดใหม่จาก GitHub
cd /opt/cve-portal
sudo git pull
sudo chown -R www-data:www-data /opt/cve-portal
sudo systemctl restart cve-portal
```

---

## 5. รันทดสอบบนเครื่อง Windows
```powershell
python server.py --host 127.0.0.1 --port 8080
```
แล้วเปิดเบราว์เซอร์ที่ `http://127.0.0.1:8080/`
