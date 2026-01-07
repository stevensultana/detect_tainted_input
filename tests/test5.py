# test5.py
import sys
import os

def log(msg):
    print("LOG:", msg)

arg = sys.argv[1]
env = os.environ["HOME"]

combined = arg + env
msg = "Path is: " + combined

msg += "_extra"

log(msg)
