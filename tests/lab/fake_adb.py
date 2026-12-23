#!/usr/bin/env python3
"""Stands in for adb: the 'phone' is the lab container, so its real /proc/net is read."""
import os
import sys

a = sys.argv[1:]
if a == ["devices"]:
    print("List of devices attached\nLAB1\tdevice")
    sys.exit()
cmd = " ".join(a[3:])
canned = {"pm list packages -U -3": "package:com.shop.app uid:10234", "getprop ro.product.model": "Lab phone",
          "settings get global mobile_data": "0", "settings get global private_dns_mode": "opportunistic"}
if cmd in canned:
    print(canned[cmd])
elif cmd == "pm list packages -U":
    print("package:com.shop.app uid:10234\npackage:com.google.android.gms uid:10111")
elif cmd.startswith("dumpsys"):
    print("  topResumedActivity=ActivityRecord{1 u0 com.shop.app/.Main t1}")
elif cmd.startswith(("am ", "monkey ")):
    open(os.environ["FAKE_ADB_LOG"], "a").write(cmd + "\n")
else:
    os.execvp("docker", ["docker", "exec", os.environ["LAB_PHONE"], "sh", "-c", cmd])
