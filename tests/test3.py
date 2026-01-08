# test3.py
def handle(data):
    print("Handling:", data)

name = input("Name: ")
info = {"username": name, "active": True}
items = [1, 2, name]

handle(info)
thing = handle(items)
