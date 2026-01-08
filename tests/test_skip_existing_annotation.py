x = input()
y = x  # TAINTED: 'y' derived from tainted data
z = y
