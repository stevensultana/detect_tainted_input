# test2.py
def process(value):
    print("Processing:", value)

raw = input("Value: ")
cleaned = raw.strip()
final = cleaned + "_suffix"

process(final)
