# pandas on a granted file. Needs: --library pandas --read-dir data=...
import pandas as pd


orders = pd.read_csv("data/orders.csv")
by_region = (
    orders.groupby("region")["revenue"]
    .agg(["count", "sum"])
    .sort_values("sum", ascending=False)
)
print(by_region.to_string())
by_region["sum"].idxmax()
