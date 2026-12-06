import datetime

from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.core.paginator import Paginator
from django.db.models import Avg, Count, Max, Min, Sum
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from shop import trading
from shop.forms import OfferForm, ProfileForm, RegisterForm
from shop.models import Breed, Goat, Location, Offer, Profile, Review, Transfer

SORTS = {
    "newest": "-id",
    "price": "price",
    "-price": "-price",
    "distance": "location__distance_km",
    "youngest": "-birth_date",
}


def home(request):
    for_sale = Goat.objects.filter(for_sale=True).count()
    traders = User.objects.count()
    featured = (Goat.objects.filter(for_sale=True).select_related("breed", "location")
                .order_by("-id")[:8])
    breeds = Breed.objects.order_by("name")
    return render(request, "shop/home.html", {
        "for_sale": for_sale, "traders": traders, "featured": featured, "breeds": breeds})


def goat_list(request):
    qs = Goat.objects.select_related("breed", "location")
    f = request.GET
    if f.get("all") != "1":
        qs = qs.filter(for_sale=True)
    if f.get("breed"):
        qs = qs.filter(breed__slug=f["breed"])
    if f.get("sex") in ("F", "M"):
        qs = qs.filter(sex=f["sex"])
    if f.get("origin"):
        qs = qs.filter(origin=f["origin"])
    if f.get("max_km", "").isdigit():
        qs = qs.filter(location__distance_km__lte=int(f["max_km"]))
    if f.get("max_price", "").isdigit():
        qs = qs.filter(price__lte=int(f["max_price"]))
    if f.get("max_age", "").isdigit():
        born = datetime.date.today() - datetime.timedelta(days=365 * int(f["max_age"]))
        qs = qs.filter(birth_date__gte=born)
    qs = qs.order_by(SORTS.get(f.get("sort"), "-id"))
    page = Paginator(qs, 24).get_page(f.get("page"))
    origins = sorted(Goat.objects.order_by().values_list("origin", flat=True).distinct())
    query = f.copy()
    query.pop("page", None)
    return render(request, "shop/goat_list.html", {
        "page": page, "breeds": Breed.objects.order_by("name"), "origins": origins,
        "f": f, "query": query.urlencode()})


def goat_detail(request, tag):
    goat = get_object_or_404(Goat.objects.select_related("breed", "location", "owner__profile__breed"), tag=tag)
    history = (Transfer.objects.filter(goat=goat).select_related("from_user__profile", "to_user__profile")
               .order_by("-created")[:8])
    offers = []
    form = None
    if request.user.is_authenticated:
        if request.user.id == goat.owner_id:
            offers = (Offer.objects.filter(goat=goat, status="open").select_related("buyer__profile", "swap_goat")
                      .order_by("-created"))
        else:
            mine = Goat.objects.filter(owner=request.user).order_by("name")[:50]
            form = OfferForm(my_goats=mine)
    return render(request, "shop/goat_detail.html", {
        "goat": goat, "history": history, "offers": offers, "form": form})


@login_required
@require_POST
def goat_buy(request, tag):
    goat = get_object_or_404(Goat, tag=tag)
    if trading.buy(goat.id, request.user):
        messages.success(request, "%s is yours." % goat.name)
    else:
        messages.error(request, "%s is no longer for sale." % goat.name)
    return redirect("goat", tag=tag)


@login_required
@require_POST
def goat_offer(request, tag):
    goat = get_object_or_404(Goat, tag=tag)
    mine = Goat.objects.filter(owner=request.user)
    form = OfferForm(request.POST, my_goats=mine)
    if goat.owner_id == request.user.id or not form.is_valid():
        messages.error(request, "That offer did not work: %s" % (form.errors.as_text() or "it is your goat"))
        return redirect("goat", tag=tag)
    swap = None
    if form.cleaned_data["swap_goat"]:
        swap = mine.get(tag=form.cleaned_data["swap_goat"])
    Offer.objects.create(goat=goat, buyer=request.user, seller_id=goat.owner_id, swap_goat=swap,
                         amount=form.cleaned_data["amount"], message=form.cleaned_data["message"],
                         created=timezone.now())
    messages.success(request, "Offer sent to %s." % goat.owner.username)
    return redirect("goat", tag=tag)


@login_required
def herd(request):
    qs = Goat.objects.filter(owner=request.user).select_related("breed", "location").order_by("name")
    page = Paginator(qs, 24).get_page(request.GET.get("page"))
    return render(request, "shop/herd.html", {"page": page})


@login_required
@require_POST
def herd_update(request, tag):
    goat = get_object_or_404(Goat, tag=tag, owner=request.user)
    goat.for_sale = request.POST.get("for_sale") == "on"
    if request.POST.get("price", "").isdigit():
        goat.price = int(request.POST["price"])
    goat.save(update_fields=["for_sale", "price"])
    messages.success(request, "%s updated." % goat.name)
    return redirect(request.POST.get("next") or "herd")


@login_required
def offers(request):
    incoming = (Offer.objects.filter(seller=request.user, status="open")
                .select_related("goat", "swap_goat", "buyer__profile").order_by("-created")[:50])
    outgoing = (Offer.objects.filter(buyer=request.user)
                .select_related("goat", "swap_goat", "seller__profile").order_by("-created")[:50])
    return render(request, "shop/offers.html", {"incoming": incoming, "outgoing": outgoing})


@login_required
@require_POST
def offer_action(request, pk, action):
    if action == "accept":
        if trading.accept(pk, request.user):
            messages.success(request, "Deal done.")
        else:
            messages.error(request, "That offer can no longer be accepted.")
    elif action == "decline":
        Offer.objects.filter(pk=pk, seller=request.user, status="open").update(status="declined")
    elif action == "withdraw":
        Offer.objects.filter(pk=pk, buyer=request.user, status="open").update(status="withdrawn")
    return redirect("offers")


def breed_list(request):
    return render(request, "shop/breed_list.html", {"breeds": Breed.objects.order_by("name")})


def breed_detail(request, slug):
    breed = get_object_or_404(Breed, slug=slug)
    reviews = Review.objects.filter(breed=breed).select_related("user__profile").order_by("-created")[:5]
    goats = (Goat.objects.filter(breed=breed, for_sale=True).select_related("location")
             .order_by("price")[:8])
    fans = Profile.objects.filter(breed=breed).count()
    return render(request, "shop/breed_detail.html", {
        "breed": breed, "reviews": reviews, "goats": goats, "fans": fans})


def person(request, username):
    who = get_object_or_404(User.objects.select_related("profile__breed", "profile__location"), username=username)
    goats = Goat.objects.filter(owner=who).select_related("breed").order_by("-id")[:12]
    herd_n = Goat.objects.filter(owner=who).count()
    trades = (Transfer.objects.filter(to_user=who).select_related("goat", "from_user__profile")
              .order_by("-created")[:8])
    return render(request, "shop/person.html", {
        "who": who, "goats": goats, "herd_n": herd_n, "trades": trades})


@login_required
def account(request):
    profile, _ = Profile.objects.get_or_create(user=request.user, defaults={"display_name": request.user.username})
    if request.method == "POST":
        form = ProfileForm(request.POST, request.FILES, instance=profile)
        if form.is_valid():
            form.save()
            messages.success(request, "Profile saved.")
            return redirect("person", username=request.user.username)
    else:
        form = ProfileForm(instance=profile)
    return render(request, "shop/account.html", {"form": form})


def register(request):
    if request.method == "POST":
        form = RegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            Profile.objects.create(user=user, display_name=form.cleaned_data["display_name"],
                                   breed=form.cleaned_data["breed"],
                                   location=Location.objects.order_by("distance_km").first())
            login(request, user)
            messages.success(request, "Welcome to the herd!")
            return redirect("account")
    else:
        form = RegisterForm()
    return render(request, "registration/register.html", {"form": form})


# --- reports: deliberately bad ORM ------------------------------------------

LEADERBOARD_SINCE = datetime.datetime(2025, 12, 1, tzinfo=datetime.timezone.utc)


def leaderboard(request):
    # Two unrelated reverse joins in one annotate: goats x recent reviews per breed.
    rows = (Breed.objects.filter(purpose="dairy", reviews__created__gte=LEADERBOARD_SINCE)
            .annotate(goats_n=Count("goats", distinct=True), reviews_n=Count("reviews", distinct=True),
                      rating=Avg("reviews__rating"), top_price=Max("goats__price"))
            .order_by("-rating"))
    return render(request, "shop/leaderboard.html", {"rows": rows, "since": LEADERBOARD_SINCE})


def traders(request):
    # Sales x purchases per user in one annotate, then a sort over every user.
    rows = (User.objects.select_related("profile")
            .annotate(sales=Count("sold", distinct=True), buys=Count("bought", distinct=True),
                      revenue=Sum("sold__price"), last_buy=Max("bought__created"))
            .order_by("-revenue")[:25])
    return render(request, "shop/traders.html", {"rows": rows})


def search(request):
    # A case-insensitive regex over every goat's description.
    q = request.GET.get("q", "escape artist")
    rows = (Goat.objects.filter(description__iregex=q).select_related("breed", "location")
            .order_by("price")[:48])
    return render(request, "shop/search.html", {"q": q, "rows": rows})


# --- statistics: aggregates over the whole market --------------------------

PURPOSES = ("dairy", "meat", "fiber", "pet")


def money(v):
    if v is None:
        return "-"
    return "$%s" % format(round(v), ",")


def report(request, title, note, cols, rows):
    return render(request, "shop/report.html", {"title": title, "note": note, "cols": cols, "rows": rows})


def reports(request):
    return render(request, "shop/reports.html", {"breeds": Breed.objects.order_by("name"), "purposes": PURPOSES})


def breed_stats(request, slug):
    # One breed's goats x its reviews in one annotate.
    b = get_object_or_404(
        Breed.objects.annotate(goats_n=Count("goats", distinct=True), reviews_n=Count("reviews", distinct=True),
                               rating=Avg("reviews__rating"), avg_price=Avg("goats__price"),
                               min_price=Min("goats__price"), max_price=Max("goats__price")),
        slug=slug)
    rows = [["Goats", b.goats_n], ["Reviews", b.reviews_n], ["Rating", "%.2f" % (b.rating or 0)],
            ["Average price", money(b.avg_price)], ["Cheapest", money(b.min_price)], ["Dearest", money(b.max_price)]]
    return report(request, "%s market" % b.name, b.origin, ["", ""], rows)


def purpose_board(request, purpose):
    # The leaderboard for any purpose, with the same goats x reviews join.
    qs = (Breed.objects.filter(purpose=purpose, reviews__created__gte=LEADERBOARD_SINCE)
          .annotate(goats_n=Count("goats", distinct=True), reviews_n=Count("reviews", distinct=True),
                    rating=Avg("reviews__rating"), low_price=Min("goats__price"), top_price=Max("goats__price"))
          .order_by("-rating"))
    rows = [[b.name, "%.2f" % b.rating, b.reviews_n, b.goats_n, money(b.low_price), money(b.top_price)] for b in qs]
    return report(request, "Best %s breeds" % purpose, "Rated by reviews since Dec 1, 2025.",
                  ["Breed", "Rating", "Reviews", "Goats", "Cheapest", "Dearest"], rows)


def regions(request):
    # Goats x offers x transfers per region.
    qs = (Location.objects.values("region")
          .annotate(towns=Count("id", distinct=True), goats_n=Count("goats", distinct=True),
                    offers_n=Count("goats__offers", distinct=True), avg_offer=Avg("goats__offers__amount"),
                    sold_n=Count("goats__transfers", distinct=True), avg_sale=Avg("goats__transfers__price"))
          .order_by("region"))
    rows = [[r["region"], r["towns"], r["goats_n"], r["offers_n"], money(r["avg_offer"]), r["sold_n"],
             money(r["avg_sale"])] for r in qs]
    return report(request, "Regions", "Where the goats are, and how they trade.",
                  ["Region", "Towns", "Goats", "Offers", "Average offer", "Sold", "Average sale"], rows)


def origins(request):
    # Goats per country of birth, with their offers and sales.
    qs = (Goat.objects.values("origin")
          .annotate(goats_n=Count("id", distinct=True), breeds_n=Count("breed", distinct=True),
                    offers_n=Count("offers", distinct=True), avg_price=Avg("price"),
                    sold_n=Count("transfers", distinct=True))
          .order_by("-goats_n"))
    rows = [[r["origin"], r["goats_n"], r["breeds_n"], r["offers_n"], r["sold_n"], money(r["avg_price"])] for r in qs]
    return report(request, "Countries of birth", "Every goat, by where it was born.",
                  ["Country", "Goats", "Breeds", "Offers", "Sold", "Average price"], rows)


def ratings(request):
    # Every review, counted by breed and star.
    qs = Review.objects.values("breed__name", "rating").annotate(n=Count("id")).order_by("breed__name", "rating")
    by = {}
    for r in qs:
        by.setdefault(r["breed__name"], [0, 0, 0, 0, 0])[r["rating"] - 1] = r["n"]
    rows = [[name] + list(reversed(stars)) for name, stars in by.items()]
    return report(request, "Ratings", "Reviews per breed, by stars.", ["Breed", "5", "4", "3", "2", "1"], rows)


def prices(request):
    # Asking prices of goats for sale, per breed.
    qs = (Goat.objects.filter(for_sale=True).values("breed__name")
          .annotate(n=Count("id"), lo=Min("price"), avg=Avg("price"), hi=Max("price"), weight=Avg("weight_kg"))
          .order_by("-avg"))
    rows = [[r["breed__name"], r["n"], money(r["lo"]), money(r["avg"]), money(r["hi"]), "%.1f kg" % r["weight"]]
            for r in qs]
    return report(request, "Asking prices", "Goats for sale, per breed.",
                  ["Breed", "For sale", "Cheapest", "Average", "Dearest", "Average weight"], rows)
