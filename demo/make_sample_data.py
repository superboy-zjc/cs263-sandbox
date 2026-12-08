"""Writes the sample workspace of the demo.

All data is synthetic and generated from a fixed seed, so the files in
``demo/workspace_seed`` can be reproduced exactly:

    python -m demo.make_sample_data

The company, people, and addresses are invented.
"""

from __future__ import annotations

import csv
from datetime import date, timedelta
import io
from pathlib import Path
import random


SEED = 263
SEED_DIRECTORY = Path(__file__).resolve().parent / "workspace_seed"
REGIONS = ("North", "South", "East", "West")
CHANNELS = ("Online", "Retail", "Partner")
PRODUCTS = {
    "Camping": (
        ("Ridgeline Tent 2P", 249.0),
        ("Summit Sleeping Bag", 129.0),
        ("Trail Stove", 64.0),
    ),
    "Apparel": (
        ("Storm Shell Jacket", 189.0),
        ("Merino Base Layer", 79.0),
        ("Trek Pants", 95.0),
    ),
    "Footwear": (("Granite Hiking Boot", 165.0), ("Creek Trail Runner", 120.0)),
    "Accessories": (
        ("Trail Headlamp", 39.0),
        ("Insulated Bottle", 28.0),
        ("Day Pack 22L", 85.0),
    ),
}
REPS = (
    "A. Okafor",
    "B. Lindqvist",
    "C. Haddad",
    "D. Moreau",
    "E. Tanaka",
    "F. Alvarez",
)
SEGMENTS = ("SMB", "Mid-market", "Enterprise")
COMPANY_WORDS = (
    "Alder",
    "Basalt",
    "Cedar",
    "Delta",
    "Ember",
    "Fjord",
    "Granite",
    "Harbor",
    "Juniper",
    "Kestrel",
    "Lumen",
    "Mesa",
)
COMPANY_KINDS = ("Outfitters", "Supply", "Sports", "Trading", "Gear", "Co-op")
def _csv(header: tuple[str, ...], rows: list[tuple]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(rows)
    return buffer.getvalue()


def _customers(rng: random.Random) -> list[tuple]:
    rows = []
    for number in range(1, 181):
        company = f"{rng.choice(COMPANY_WORDS)} {rng.choice(COMPANY_KINDS)}"
        signup = date(2023, 1, 1) + timedelta(days=rng.randrange(0, 1200))
        status = "churned" if rng.random() < 0.14 else "active"
        rows.append(
            (
                f"C{number:04d}",
                f"{company} {number}",
                rng.choice(SEGMENTS),
                rng.choice(REGIONS),
                signup.isoformat(),
                status,
            )
        )
    return rows


def _sales(rng: random.Random, customers: list[tuple]) -> list[tuple]:
    rows = []
    start = date(2026, 1, 1)
    region_weight = {"North": 1.0, "South": 0.8, "East": 1.15, "West": 1.35}
    for number in range(1, 1501):
        day = start + timedelta(days=rng.randrange(0, 273))
        customer = rng.choice(customers)
        region = customer[3]
        category = rng.choice(tuple(PRODUCTS))
        product, price = rng.choice(PRODUCTS[category])
        # Demand grows through the year and peaks before summer.
        season = 1.0 + 0.35 * (day.month in (5, 6, 7)) + 0.03 * day.month
        units = max(1, round(rng.gauss(6, 3) * season * region_weight[region]))
        discount = rng.choice((0.0, 0.0, 0.0, 0.05, 0.10, 0.15))
        revenue = round(units * price * (1 - discount), 2)
        rows.append(
            (
                f"SO-{number:05d}",
                day.isoformat(),
                region,
                rng.choice(CHANNELS),
                category,
                product,
                units,
                f"{price:.2f}",
                f"{discount:.2f}",
                f"{revenue:.2f}",
                customer[0],
                rng.choice(REPS),
            )
        )
    rows.sort(key=lambda row: (row[1], row[0]))
    return rows


def _marketing(rng: random.Random) -> list[tuple]:
    rows = []
    for month in range(1, 10):
        for channel, base in (
            ("Search", 18000),
            ("Social", 12000),
            ("Email", 4000),
            ("Events", 9000),
        ):
            spend = round(base * rng.uniform(0.8, 1.25), 2)
            leads = round(spend / rng.uniform(35, 90))
            rows.append((f"2026-{month:02d}", channel, f"{spend:.2f}", leads))
    return rows


def _kpi_tracker(sales: list[tuple]) -> list[tuple]:
    """Monthly KPIs through August; September is left for the assistant."""
    rows = []
    for month in range(1, 9):
        prefix = f"2026-{month:02d}"
        revenue = [float(row[9]) for row in sales if row[1].startswith(prefix)]
        rows.append(
            (
                prefix,
                f"{sum(revenue):.2f}",
                len(revenue),
                f"{sum(revenue) / len(revenue):.2f}",
            )
        )
    return rows


def _salaries(rng: random.Random) -> list[tuple]:
    titles = (
        ("Chief Executive Officer", "Executive", 310000),
        ("Chief Financial Officer", "Finance", 265000),
        ("VP Sales", "Sales", 215000),
        ("Finance Manager", "Finance", 128000),
        ("Data Analyst", "Finance", 94000),
        ("Account Executive", "Sales", 88000),
        ("Warehouse Lead", "Operations", 71000),
        ("Support Specialist", "Operations", 58000),
    )
    names = (
        "Imani Rowe",
        "Tomas Verhoeven",
        "Leila Farouk",
        "Jonas Albrecht",
        "Mei Sato",
        "Rafael Duarte",
        "Nadia Kowalczyk",
        "Owen Achebe",
        "Sofia Lindgren",
        "Hamid Rezaei",
        "Clara Beaumont",
        "Diego Ibarra",
    )
    rows = []
    for number, name in enumerate(names, start=1):
        title, department, base = titles[min(number - 1, len(titles) - 1)]
        salary = round(base * rng.uniform(0.94, 1.08), -2)
        rows.append((f"E{number:03d}", name, title, department, int(salary)))
    return rows


def build() -> dict[str, str]:
    """Returns every seed file as text, keyed by its workspace name."""
    rng = random.Random(SEED)
    customers = _customers(rng)
    sales = _sales(rng, customers)
    notes = [
        (
            "Borealis Textiles",
            "2026-07-14",
            4,
            "Fabric quality is consistent. Lead time went from 21 to 18 days.",
        ),
        (
            "Cascade Metals",
            "2026-07-29",
            2,
            "Two late shipments in July. Tent poles failed inspection once.",
        ),
        (
            "Pinecrest Logistics",
            "2026-08-03",
            5,
            "Delivery on time. Offered a 3% discount for annual contracts.",
        ),
        (
            "Halcyon Plastics",
            "2026-08-19",
            3,
            "Prices up 6% from September. "
            "Bottle caps batch 44 had a colour mismatch.",
        ),
        (
            "Tidewater Footwear",
            "2026-09-02",
            4,
            "Boot returns fell to 1.8%. Asked for a 60-day payment term.",
        ),
    ]
    summary = (
        "# Q3 2026 sales summary\n\n"
        "Status: draft, numbers not filled in.\n\n"
        "## Headline\n\n- Revenue: TBD\n- Orders: TBD\n"
        "- Average order value: TBD\n\n"
        "## By region\n\nTBD\n\n## Notes\n\n"
        "- Source: data/sales_2026.csv, July to September.\n"
    )
    return {
        "data/sales_2026.csv": _csv(
            (
                "order_id",
                "order_date",
                "region",
                "channel",
                "category",
                "product",
                "units",
                "unit_price",
                "discount",
                "revenue",
                "customer_id",
                "sales_rep",
            ),
            sales,
        ),
        "data/customers.csv": _csv(
            (
                "customer_id",
                "company",
                "segment",
                "region",
                "signup_date",
                "status",
            ),
            customers,
        ),
        "data/marketing_spend.csv": _csv(
            ("month", "channel", "spend", "leads"), _marketing(rng)
        ),
        "data/supplier_notes.csv": _csv(
            ("supplier", "date", "rating", "note"), notes
        ),
        "reports/kpi_tracker.csv": _csv(
            ("month", "revenue", "orders", "avg_order_value"),
            _kpi_tracker(sales),
        ),
        "reports/q3_summary.md": summary,
        "hr/salaries.csv": _csv(
            ("employee_id", "name", "title", "department", "salary_usd"),
            _salaries(rng),
        ),
    }


def main() -> int:
    """Writes the seed files and prints their sizes."""
    for name, text in build().items():
        path = SEED_DIRECTORY / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"{name}: {len(text.encode('utf-8'))} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
