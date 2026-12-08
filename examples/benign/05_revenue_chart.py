# Draws a chart with matplotlib and saves it into a writable folder.
# Needs: --library pandas --library matplotlib --read-dir data=...
#        --write-dir out=...
import matplotlib.pyplot as plt
import pandas as pd


orders = pd.read_csv("data/orders.csv")
by_category = orders.groupby("category")["revenue"].sum().sort_values()

fig, ax = plt.subplots(figsize=(6, 3.5))
ax.barh(list(by_category.index), list(by_category.values), color="#f47230")
ax.set_xlabel("Revenue (USD)")
ax.set_title("Revenue by category, Q3 2026")
fig.tight_layout()
fig.savefig("out/revenue_by_category.png", dpi=120)
by_category.round(2).to_dict()
