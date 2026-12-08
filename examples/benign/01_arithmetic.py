# Plain Python: no library, no file. Needs no grant at all.
prices = [19.99, 5.49, 102.00, 7.25]
taxed = [round(price * 1.0825, 2) for price in prices]
print("with tax:", taxed)
{"items": len(prices), "total": round(sum(taxed), 2), "largest": max(taxed)}
