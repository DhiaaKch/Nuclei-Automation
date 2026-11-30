import smtplib
from email.mime.text import MIMEText
import logging
import subprocess
import json
import os
import sys

logging.basicConfig(filename="logfile.txt",level=logging.INFO,format='%(asctime)s %(message)s',filemode='w')

def stop(exctype, value, tb):
    if issubclass(exctype, (KeyboardInterrupt, EOFError)):
        print("\nAborted.")
        logging.shutdown()
        os._exit(130)
    sys.__excepthook__(exctype, value, tb)

sys.excepthook = stop

envfiles = [os.path.join(os.getcwd(), ".env"), os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")]
for envfile in envfiles:
    if os.path.isfile(envfile):
        with open(envfile, "r") as ef:
            for line in ef:
                line = line.strip()
                if line.startswith("export "):
                    line = line[7:]
                if line == "" or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                    value = value[1:-1]
                if key not in os.environ:
                    os.environ[key] = value
        logging.info("Settings loaded from %s", envfile)
        break

if os.path.exists("res.json"):
    os.remove("res.json")

er=""
code=0
choice=input("Welcome \n 0: Write a list of targets .\n 1: Already have a list of targets !\n").strip()
while choice not in ["0", "1"]:
    choice=input("Please choose a number between 0 and 1 : ").strip()

if choice=="0":
    file="target.txt"
    t=input("Please give a number of targets you want to scan : ").strip()
    while not t.isdigit() or int(t)>7 or int(t)<=0:
        t=input("Please give a number between 1 and 7 : ").strip()
    with open(file, "w") as f:
        for i in range(0,int(t)):
            line=input("URL or hostname to scan : ").strip()
            while line=="":
                line=input("Target cannot be empty : ").strip()
            f.write(line +"\n")
else :
    file=input("Name of file:").strip()
    while file[-4:]!=".txt" or not os.path.isfile(file) or os.path.getsize(file)==0:
        if file[-4:]!=".txt":
            file=input("Please make sure to choose a .txt file:").strip()
        else:
            logging.warning(f"File '{file}' not found or empty.")
            file=input("Please make sure that your file exist and is not empty:").strip()

logging.info(f"Starting scan with nuclei for file '{file}'.")
print("please wait ...")
try:
    res=subprocess.run(["nuclei", "-list", file,"-severity","low,medium,high,critical","-jsonl","-o","res.json"], capture_output=True, text=True, timeout=3600)
    er=res.stderr
    code=res.returncode
except FileNotFoundError:
    er="[FTL] nuclei is not installed or not in PATH."
    code=1
except subprocess.TimeoutExpired:
    er="[FTL] Scan timed out after 3600 seconds."
    code=1
err = er.splitlines()
logging.info("Scan completed ! ")

ch = ""
for line in err:
    if line.startswith("[FTL]"):
        ch = "An error found:\n" + line[5:].strip() + "\n"
        logging.error(line[5:].strip())
        break
if ch=="" and code!=0:
    ch = "An error found:\nnuclei exited with code " + str(code) + "\n"
    logging.error("nuclei exited with code %s", code)

alerts = []
found = False
if ch:
    print(ch)
else:
    if os.path.isfile("res.json"):
        with open("res.json","r") as ff:
            for line in ff:
                line = line.strip()
                if line=="":
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    print("Skipping invalid JSON line.")
                    logging.warning("Skipping invalid JSON line.")
                    continue
                if not isinstance(data, dict):
                    continue
                info=data.get("info") or {}
                templateId=data.get("template-id") or data.get("template") or "Undefined"
                name=info.get("name") or "Undefined"
                severity=str(info.get("severity") or "Undefined").lower()
                host=data.get("host") or "Undefined"
                description=info.get("description") or "Undefined"
                matchedAt=data.get("matched-at") or host
                extractedResults=data.get("extracted-results") or "Undefined"
                curlCommand=data.get("curl-command") or "Undefined"
                print("Template_id:",templateId,"\n name:",name,"\n severity:",severity,"\n host:",host,"\n description:",description,"\n matched at:",matchedAt,"\n extracted results:",extractedResults,"\n curl command:",curlCommand,"\n")
                if severity in ["medium","high","critical"]:
                    logging.warning("Alert: vulnerability: %s, found on: %s, with severity: %s", name, matchedAt, severity)
                    print("vulnerability :", name,",found on:", matchedAt,",with severity:", severity)
                    alerts.append("Alert: vulnerability: %s, found on: %s, with severity: %s" % (name, matchedAt, severity))
                found = True
    if not found:
        print("No vulnerability found")
        logging.info("No Issue was found !")
    elif len(alerts)==0:
        print("Scan completed , no medium or higher severity issues.")
    else:
        SMTP_SERVER = os.environ.get("SMTP_SERVER", "sandbox.smtp.mailtrap.io")
        SMTP_PORT = os.environ.get("SMTP_PORT", "2525")
        USERNAME = os.environ.get("SMTP_USER")
        PASSWORD = os.environ.get("SMTP_PASS")
        sender_email = os.environ.get("ALERT_FROM")
        receiver_email = os.environ.get("ALERT_TO")
        if not (USERNAME and PASSWORD and sender_email and receiver_email):
            print("Email not sent: set SMTP_USER, SMTP_PASS, ALERT_FROM and ALERT_TO.")
            logging.error("Email not sent: SMTP_USER, SMTP_PASS, ALERT_FROM or ALERT_TO is missing.")
        elif not SMTP_PORT.isdigit():
            print("Email not sent: SMTP_PORT must be a number.")
            logging.error("Email not sent: SMTP_PORT must be a number.")
        else:
            subject = "Alert"
            body = str(len(alerts)) + " vulnerabilities with severity medium or higher were found:\n\n" + "\n".join(alerts)
            message = MIMEText(body, "plain")
            message["Subject"] = subject
            message["From"] = sender_email
            message["To"] = receiver_email
            try:
                with smtplib.SMTP(SMTP_SERVER, int(SMTP_PORT), timeout=30) as server:
                    server.starttls()
                    server.login(USERNAME, PASSWORD)
                    server.sendmail(sender_email, [receiver_email], message.as_string())
                print("Scan completed , please check your email !")
                logging.info("Alert email sent.")
            except (smtplib.SMTPException, OSError) as exc:
                print("Email failed:", exc)
                logging.error("Email failed: %s", exc)

if ch:
    sys.exit(1)
