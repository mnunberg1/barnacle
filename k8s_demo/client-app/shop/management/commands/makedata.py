"""Builds the shared goat data: /data/goats.sqlite3.xz, which the demo loads on first run.

    python3 manage.py makedata --goats 100000

The output is fixed for a given --goats: the same seed always gives the same data.
"""
import datetime
import lzma
import math
import os
import random
import shutil
from decimal import Decimal

from django.contrib.auth.hashers import make_password
from django.contrib.auth.models import User
from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.db import connections, transaction
from django.utils.text import slugify

from shop.models import Breed, Goat, Location, Offer, Profile, Review, Transfer

DB = "seed"
BATCH = 5000
EPOCH = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
HUB = (44.26, -72.58)  # the shop's yard

BREEDS = [
    ("Alpine", "France", "dairy", "#7c9a5e"), ("Angora", "Turkey", "fiber", "#d9c8a9"),
    ("Anglo-Nubian", "England", "dairy", "#a0522d"), ("Arapawa", "New Zealand", "pet", "#8b6f47"),
    ("Australian Cashmere", "Australia", "fiber", "#c4a484"), ("Bagot", "England", "pet", "#3b3b3b"),
    ("Barbari", "India", "meat", "#e8d5b5"), ("Beetal", "Pakistan", "dairy", "#6b4226"),
    ("Black Bengal", "Bangladesh", "meat", "#222222"), ("Boer", "South Africa", "meat", "#b5651d"),
    ("Damascus", "Syria", "dairy", "#8b4513"), ("Golden Guernsey", "Guernsey", "dairy", "#daa520"),
    ("Jamnapari", "India", "dairy", "#f5f5dc"), ("Kalahari Red", "South Africa", "meat", "#a52a2a"),
    ("Kiko", "New Zealand", "meat", "#f0ead6"), ("LaMancha", "United States", "dairy", "#9c7c5c"),
    ("Myotonic", "United States", "meat", "#4a4a4a"), ("Nigerian Dwarf", "West Africa", "pet", "#c08552"),
    ("Oberhasli", "Switzerland", "dairy", "#7b3f00"), ("Pygmy", "Cameroon", "pet", "#5c5c5c"),
    ("Pygora", "United States", "fiber", "#e6dccb"), ("Saanen", "Switzerland", "dairy", "#fafafa"),
    ("San Clemente Island", "United States", "pet", "#8a5a44"), ("Savanna", "South Africa", "meat", "#fffaf0"),
    ("Spanish", "United States", "meat", "#996633"), ("Toggenburg", "Switzerland", "dairy", "#8d6e4f"),
    ("Valais Blackneck", "Switzerland", "pet", "#111111"), ("Verata", "Spain", "meat", "#5a3a22"),
]
FIRST = ["Ava", "Ben", "Cora", "Dev", "Eli", "Fay", "Gus", "Hana", "Ivo", "Jun", "Kit", "Lia", "Max",
         "Nia", "Oto", "Pia", "Quin", "Rhea", "Sol", "Tess", "Uma", "Vic", "Wren", "Xan", "Yara", "Zed"]
LAST = ["Hill", "Brook", "Stone", "Field", "Marsh", "Glen", "Ridge", "Moss", "Vale", "Ash", "Birch",
        "Croft", "Dale", "Fern", "Heath", "Lowe", "Moor", "Pike", "Reed", "Thorn"]
GOAT_NAMES = ["Billy", "Nanny", "Clover", "Daisy", "Pepper", "Biscuit", "Thistle", "Hazel", "Juniper",
              "Maple", "Pickles", "Rosie", "Willow", "Bramble", "Fennel", "Ginger", "Nutmeg", "Basil",
              "Olive", "Pippin", "Waffles", "Truffle", "Dumpling", "Marmalade", "Sprout", "Button",
              "Cocoa", "Hamish", "Gertie", "Fergus", "Mabel", "Otis", "Pearl", "Rufus", "Tilly", "Winnie"]
COLORS = ["white", "cream", "tan", "chamois", "red", "brown", "chocolate", "black", "grey",
          "spotted", "pied", "roan", "buckskin", "two-tone"]
COUNTRIES = ["France", "Switzerland", "Spain", "Turkey", "India", "South Africa", "New Zealand",
             "United States", "Canada", "Mexico", "England", "Ireland", "Norway", "Greece", "Morocco",
             "Kenya", "Australia", "Argentina", "Nepal", "Mongolia"]
REGIONS = ["Green Mountains", "Champlain Valley", "Northeast Kingdom", "White Mountains", "Berkshires",
           "Adirondacks", "Finger Lakes", "Lakes Region", "Pioneer Valley", "Monadnock"]
SYLL = ["ash", "bury", "brook", "dale", "field", "ford", "ham", "hill", "holm", "ley", "mere",
        "mont", "port", "ridge", "stead", "ton", "vale", "well", "wick", "wood"]
PREF = ["North", "South", "East", "West", "Upper", "Lower", "Old", "New", "Great", "Little"]
WORDS = ["friendly", "hardy", "curious", "calm", "vocal", "gentle", "stubborn", "playful", "healthy",
         "glossy", "sturdy", "milky", "woolly", "nimble", "hungry", "sleepy", "loves", "hay", "barn",
         "pasture", "hooves", "horns", "kids", "browse", "minerals", "fence", "climber", "escape",
         "artist", "good", "with", "children", "dogs", "chickens", "halter", "trained", "polled",
         "disbudded", "registered", "vaccinated", "first", "freshener", "proven", "herd", "queen"]


def text(rnd, n):
    return " ".join(rnd.choice(WORDS) for _ in range(n)).capitalize() + "."


def when(rnd, days):
    return EPOCH - datetime.timedelta(seconds=rnd.randrange(0, days * 86400))


def km(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 6371 * 2 * math.asin(math.sqrt(a))


def bulk(model, rows):
    for i in range(0, len(rows), BATCH):
        model.objects.using(DB).bulk_create(rows[i:i + BATCH])


class Command(BaseCommand):
    help = "Build the shared goat data (a SQLite file) for the demo to load."

    def add_arguments(self, parser):
        parser.add_argument("--goats", type=int, default=100000)
        parser.add_argument("--out", default=None, help="packed file; default is the 'seed' database + .xz")

    def handle(self, *args, **opts):
        out = opts["out"] or connections[DB].settings_dict["NAME"] + ".xz"
        path = "/tmp/goats.sqlite3"
        connections[DB].settings_dict["NAME"] = path
        if os.path.exists(path):
            os.unlink(path)
        call_command("migrate", database=DB, verbosity=0)

        rnd = random.Random(2026)
        n_goats = opts["goats"]
        n_users = max(n_goats // 1000, 10)

        with transaction.atomic(using=DB):
            bulk(Breed, [Breed(id=i + 1, slug=slugify(n), name=n, origin=o, purpose=p, color=c,
                               description="The %s is a %s goat from %s. %s" % (n, p, o, text(rnd, 24)),
                               base_price=Decimal(rnd.randrange(150, 900)))
                         for i, (n, o, p, c) in enumerate(BREEDS)])
            locs = []
            for i in range(240):
                lat = HUB[0] + rnd.uniform(-2.5, 2.5)
                lon = HUB[1] + rnd.uniform(-3.5, 3.5)
                name = "%s %s" % (rnd.choice(PREF), rnd.choice(SYLL).capitalize() + rnd.choice(SYLL))
                locs.append(Location(id=i + 1, name=name, region=rnd.choice(REGIONS), lat=round(lat, 4),
                                     lon=round(lon, 4), distance_km=round(km(HUB[0], HUB[1], lat, lon))))
            bulk(Location, locs)
            self.stdout.write("breeds, locations")

            goats_pw = make_password("goats", salt="goatshop")
            users = [User(id=1, username="user", password=make_password("user", salt="goatshop"),
                          first_name="Demo", last_name="User", email="user@example.com",
                          date_joined=EPOCH)]
            for i in range(2, n_users + 1):
                f, l = rnd.choice(FIRST), rnd.choice(LAST)
                users.append(User(id=i, username="goatfan%d" % i, password=goats_pw, first_name=f,
                                  last_name=l, email="goatfan%d@example.com" % i,
                                  date_joined=when(rnd, 900)))
            bulk(User, users)
            bulk(Profile, [Profile(id=u.id, user_id=u.id, display_name="%s %s" % (u.first_name, u.last_name),
                                   breed_id=rnd.randrange(1, len(BREEDS) + 1),
                                   location_id=rnd.randrange(1, len(locs) + 1), bio=text(rnd, 6))
                           for u in users])
            self.stdout.write("%d users" % len(users))

            goats = []
            for i in range(1, n_goats + 1):
                b = rnd.randrange(1, len(BREEDS) + 1)
                goats.append(Goat(
                    id=i, tag="G%06d" % i, name=rnd.choice(GOAT_NAMES), breed_id=b, sex=rnd.choice("FM"),
                    birth_date=(EPOCH - datetime.timedelta(days=rnd.randrange(60, 4000))).date(),
                    color=rnd.choice(COLORS), weight_kg=Decimal(rnd.randrange(150, 1300)) / 10,
                    origin=rnd.choice(COUNTRIES), location_id=rnd.randrange(1, len(locs) + 1),
                    owner_id=rnd.randrange(1, n_users + 1), for_sale=rnd.random() < 0.25,
                    price=Decimal(rnd.randrange(120, 1400)), description=text(rnd, 9)))
            bulk(Goat, goats)
            self.stdout.write("%d goats" % len(goats))

            bulk(Review, [Review(breed_id=rnd.randrange(1, len(BREEDS) + 1), user_id=rnd.randrange(1, n_users + 1),
                                 rating=rnd.randrange(1, 6), body=text(rnd, 8), created=when(rnd, 700))
                          for _ in range(n_goats // 2)])
            self.stdout.write("reviews")

            transfers = []
            for _ in range(n_goats // 10):
                a, b = rnd.randrange(1, n_users + 1), rnd.randrange(1, n_users + 1)
                transfers.append(Transfer(goat_id=rnd.randrange(1, n_goats + 1), from_user_id=a, to_user_id=b,
                                          price=Decimal(rnd.randrange(100, 1400)), swap=rnd.random() < 0.1,
                                          created=when(rnd, 700)))
            bulk(Transfer, transfers)
            offers = []
            for _ in range(n_goats // 10):
                g = goats[rnd.randrange(n_goats)]
                offers.append(Offer(goat_id=g.id, seller_id=g.owner_id, buyer_id=rnd.randrange(1, n_users + 1),
                                    amount=Decimal(rnd.randrange(100, 1400)), message="",
                                    status=rnd.choices(["open", "accepted", "declined", "withdrawn"], [1, 3, 3, 1])[0],
                                    created=when(rnd, 120)))
            bulk(Offer, offers)
            self.stdout.write("transfers, offers")
        connections[DB].cursor().execute("VACUUM")
        connections[DB].close()
        with open(path, "rb") as src, lzma.open(out, "wb", preset=9) as dst:
            shutil.copyfileobj(src, dst)
        os.unlink(path)
        self.stdout.write("wrote %s" % out)
