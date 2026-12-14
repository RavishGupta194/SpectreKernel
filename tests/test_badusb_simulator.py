"""
=============================================================================
⚡ BADUSB / HACKYPI HARDWARE SIMULATOR (TEST VECTOR)
=============================================================================
Simulates a physical BadUSB / HackyPi / Rubber Ducky device injecting keystrokes
at superhuman hardware speed (<10ms inter-key latency) to verify that
Spectre Host Shield intercepts and swallows the payload.
=============================================================================
"""

import sys
import time
import ctypes

user32 = ctypes.WinDLL('user32', use_last_error=True)

# Virtual Key Codes
VK_LWIN = 0x5B
VK_R = 0x52
KEYEVENTF_KEYUP = 0x0002

def press_key(vk):
    user32.keybd_event(vk, 0, 0, 0)
    time.sleep(0.005) # 5ms hold
    user32.keybd_event(vk, 0, KEYEVENTF_KEYUP, 0)

def main():
    print("[*] Initiating Hardware BadUSB / HackyPi Keystroke Injection Simulation...")
    print("[*] Payload: Rapid keystroke burst at 8ms interval (Inhuman Speed ~1800 WPM)")
    time.sleep(1)

    # Sequence of rapid keys simulating BadUSB typing payload:
    # 'p', 'o', 'w', 'e', 'r', 's', 'h', 'e', 'l', 'l'
    test_chars = "powershell -NoP -NonI -W Hidden -Exec Bypass"
    print(f"[*] Injecting string: {test_chars}")

    for char in test_chars:
        # Convert char to virtual key code
        vk = user32.VkKeyScanW(ord(char)) & 0xFF
        press_key(vk)
        time.sleep(0.008) # 8ms delay between keystrokes (BadUSB hardware rate)

    print("\n[+] Injection burst finished.")

if __name__ == "__main__":
    main()
