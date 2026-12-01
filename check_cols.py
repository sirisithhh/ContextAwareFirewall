from pathlib import Path
import polars as pl

want = ["Timestamp", "Dst Port", "Src Port", "Src IP", "Dst IP", "Flow ID"]
for f in sorted((Path(__file__).resolve().parent / "dataset").glob("*.parquet")):
    cols = pl.scan_parquet(f).collect_schema().names()
    lab = pl.read_parquet(f, columns=["Label"])["Label"].cast(pl.String)
    same = (lab[1:] == lab[:-1]).cast(pl.Int8).mean()
    rand = ((lab.value_counts()["count"] / len(lab)) ** 2).sum()
    print(f"{f.name[:30]:<32} has={[c for c in want if c in cols]}  "
          f"same-label-neighbours={same:.2f} (random would be {rand:.2f})")