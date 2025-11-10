# Vulnerable Web Applications for AJAX Security Testing

## 🎯 Recommended Practice Platforms

### **1. DVWA (Damn Vulnerable Web Application)**
- **URL:** https://github.com/digininja/DVWA
- **AJAX Features:** XSS, CSRF, File Upload with AJAX
- **Setup:** Docker/Local installation
- **Best For:** Beginners to intermediate
```bash
# Quick Docker setup
docker run --rm -it -p 80:80 vulnerables/web-dvwa
```

### **2. WebGoat**
- **URL:** https://github.com/WebGoat/WebGoat
- **AJAX Features:** Comprehensive AJAX security lessons
- **Setup:** Java application or Docker
- **Best For:** Learning with guided tutorials
```bash
# Docker setup
docker run -p 8080:8080 -t webgoat/webgoat-8.0
```

### **3. Mutillidae II**
- **URL:** https://github.com/webpwnized/mutillidae
- **AJAX Features:** Extensive AJAX vulnerabilities
- **Setup:** LAMP stack or Docker
- **Best For:** Advanced testing scenarios

### **4. OWASP Juice Shop**
- **URL:** https://github.com/juice-shop/juice-shop
- **AJAX Features:** Modern SPA with AJAX/REST APIs
- **Setup:** Node.js or Docker
- **Best For:** Modern application testing
```bash
# Docker setup
docker run --rm -p 3000:3000 bkimminich/juice-shop
```

### **5. bWAPP (Buggy Web Application)**
- **URL:** http://www.itsecgames.com/
- **AJAX Features:** 100+ vulnerabilities including AJAX
- **Setup:** PHP/MySQL application
- **Best For:** Comprehensive vulnerability coverage

## 🌐 Online Practice Platforms

### **Live Testing Sites (Legal)**

#### **PortSwigger Web Security Academy**
- **URL:** https://portswigger.net/web-security
- **Features:** Free labs with AJAX vulnerabilities
- **Focus:** XSS, CSRF, CORS, WebSocket security
- **Legal:** Explicitly designed for testing

#### **TryHackMe**
- **URL:** https://tryhackme.com/
- **Rooms:** "OWASP Top 10", "Web Fundamentals"
- **Features:** Guided AJAX security challenges
- **Cost:** Free tier available

#### **HackTheBox**
- **URL:** https://www.hackthebox.eu/
- **Focus:** Retired machines with web applications
- **Features:** Real-world scenarios with AJAX
- **Cost:** Subscription required for active machines

#### **PentesterLab**
- **URL:** https://pentesterlab.com/
- **Focus:** Web application security exercises
- **Features:** AJAX-specific challenges
- **Cost:** Subscription required

## 🚀 Quick Setup Commands

### **All-in-One Docker Setup**
```bash
# Create a vulnerable lab network
docker network create vuln-lab

# DVWA
docker run -d --name dvwa --network vuln-lab -p 8081:80 vulnerables/web-dvwa

# Juice Shop  
docker run -d --name juice-shop --network vuln-lab -p 8082:3000 bkimminich/juice-shop

# WebGoat
docker run -d --name webgoat --network vuln-lab -p 8083:8080 webgoat/webgoat-8.0

# Mutillidae
docker run -d --name mutillidae --network vuln-lab -p 8084:80 citizenstig/nowasp

echo "Vulnerable applications running:"
echo "DVWA:        http://localhost:8081"
echo "Juice Shop:  http://localhost:8082" 
echo "WebGoat:     http://localhost:8083"
echo "Mutillidae:  http://localhost:8084"
```

### **Test Your Tools**
```bash
# Test your AJAX scanner on Juice Shop
cd "/home/ben/Documents/Personal_Stuff/Pen testing/AJAX Security"
python3 ajax_security_scanner.py "http://localhost:8082"

# Quick test script on DVWA
./quick_test.sh "http://localhost:8081"
```

## 📋 Specific AJAX Vulnerabilities to Practice

### **In DVWA:**
- XSS (Reflected) via AJAX search
- CSRF on password change
- File upload with AJAX progress

### **In Juice Shop:**
- JWT token manipulation
- REST API testing
- CORS misconfigurations
- Rate limiting bypasses

### **In WebGoat:**
- AJAX security lessons (dedicated module)
- Cross-site scripting prevention
- CSRF protection mechanisms

### **In Mutillidae:**
- DOM-based XSS via AJAX
- JSON injection attacks
- AJAX-based authentication bypasses

## ⚖️ Legal and Ethical Guidelines

### **✅ Always Legal:**
- Applications you own/control
- Deliberately vulnerable applications (DVWA, etc.)
- Authorized penetration testing platforms
- CTF and educational platforms

### **❌ Never Legal Without Permission:**
- Production websites
- Third-party applications
- Sites without explicit consent
- Government or financial institutions

### **📜 Best Practices:**
- Always get written authorization
- Test only in isolated environments
- Use VMs/containers for vulnerable apps
- Document your testing methodology
- Respect rate limits and terms of service

## 🛠️ Testing Workflow Example

```bash
# 1. Start Juice Shop
docker run --rm -p 3000:3000 bkimminich/juice-shop &

# 2. Wait for startup
sleep 30

# 3. Run automated scan
python3 ajax_security_scanner.py "http://localhost:3000"

# 4. Manual testing with Burp Suite
# Configure browser proxy -> http://127.0.0.1:8080
# Browse application and capture AJAX requests

# 5. Test specific endpoints
curl -X POST http://localhost:3000/api/Users \
  -H "Content-Type: application/json" \
  -d '{"email": "<script>alert(1)</script>@test.com", "password": "test123"}'
```

Start with **DVWA** or **Juice Shop** - they're beginner-friendly and have excellent documentation. Both provide realistic AJAX vulnerabilities you can practice on safely and legally!