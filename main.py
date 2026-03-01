import os
import requests
import json


#API_KEY = "" 
API_KEY = os.getenv("VT_API_KEY") 


FILE_HASH = "44d88612fea8a8f36de82e1278abb02f"

URL = f"https://www.virustotal.com/api/v3/files/{FILE_HASH}"

def main():
    if not API_KEY:
        print("[!] Ошибка: API ключ не найден. Задайте переменную окружения VT_API_KEY.")
        return

    headers = {
        "x-apikey": API_KEY,
        "accept": "application/json"
    }

    print(f"[*] Отправка запроса к VirusTotal для хеша: {FILE_HASH}...")

    try:
        response = requests.get(URL, headers=headers)
        if response.status_code == 200:
            data = response.json()
            print("[+] Ответ получен успешно.")
            filename = "report.json"
            with open(filename, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4, ensure_ascii=False)
            print(f"[+] Полный отчет сохранен в файл: {filename}")
            attributes = data.get("data", {}).get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})
            print("\n=== Статистика сканирования ===")
            print(f"🔴 Вредоносных (Malicious): {stats.get('malicious', 0)}")
            print(f"🟠 Подозрительных (Suspicious): {stats.get('suspicious', 0)}")
            print(f"🟢 Безопасных (Harmless): {stats.get('harmless', 0)}")
            print(f"⚪ Неопределенных (Undetected): {stats.get('undetected', 0)}")
        else:
            print(f"[-] Ошибка запроса. Код: {response.status_code}")
            print("Текст ошибки:", response.text)
    except Exception as e:
        print(f"[-] Произошла критическая ошибка: {e}")

if __name__ == "__main__":
    main()