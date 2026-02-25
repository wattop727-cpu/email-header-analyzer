import tkinter as tk
from tkinter import messagebox

def analyze_header():
    try:
        header_text = text_input.get("1.0", tk.END)
        lines = header_text.split("\n")

        headers = {}
        received_list = []
        suspicious_score = 0

        for line in lines:
            line = line.strip()

            if line.startswith("From:"):
                headers["From"] = line[5:].strip()
            elif line.startswith("To:"):
                headers["To"] = line[3:].strip()
            elif line.startswith("Subject:"):
                headers["Subject"] = line[8:].strip()
            elif line.startswith("Date:"):
                headers["Date"] = line[5:].strip()
            elif line.startswith("Received:"):
                received_list.append(line)
            elif "spf=fail" in line.lower():
                suspicious_score += 2
            elif "dkim=fail" in line.lower():
                suspicious_score += 2
            elif "dmarc=fail" in line.lower():
                suspicious_score += 2

        required_fields = ["From", "To", "Subject", "Date"]
        for field in required_fields:
            if field not in headers:
                suspicious_score += 1

        unique_received = list(set(received_list))

        result_output.delete("1.0", tk.END)
        result_output.insert(tk.END, "--- Email Header Analysis Report ---\n\n")

        for key in headers:
            result_output.insert(tk.END, f"{key}: {headers[key]}\n")

        result_output.insert(tk.END, f"\nMail Servers (Received fields): {len(unique_received)}\n")
        result_output.insert(tk.END, f"Suspicion Score: {suspicious_score}\n")

        if suspicious_score >= 4:
            result_output.insert(tk.END, "Risk Level: HIGH (Possibly Malicious)\n")
        elif suspicious_score >= 2:
            result_output.insert(tk.END, "Risk Level: MEDIUM (Suspicious)\n")
        else:
            result_output.insert(tk.END, "Risk Level: LOW (Likely Safe)\n")

    except Exception as e:
        messagebox.showerror("Error", f"Something went wrong:\n{e}")

window = tk.Tk()
window.title("Simple Email Header Analyzer")
window.geometry("700x600")

label_input = tk.Label(window, text="Paste Raw Email Header Below:")
label_input.pack()

text_input = tk.Text(window, height=15, width=80)
text_input.pack()

analyze_button = tk.Button(window, text="Analyze Header", command=analyze_header)
analyze_button.pack(pady=10)

label_output = tk.Label(window, text="Analysis Result:")
label_output.pack()

result_output = tk.Text(window, height=15, width=80)
result_output.pack()

window.mainloop()