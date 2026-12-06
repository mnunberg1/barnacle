from django.conf import settings
from django.db import models


class Breed(models.Model):
    slug = models.SlugField(unique=True)
    name = models.CharField(max_length=64)
    origin = models.CharField(max_length=64)
    purpose = models.CharField(max_length=16)  # dairy, meat, fiber, pet
    description = models.TextField()
    base_price = models.DecimalField(max_digits=10, decimal_places=2)
    color = models.CharField(max_length=7)  # accent colour for the UI

    def __str__(self):
        return self.name


class Location(models.Model):
    """A town where goats are kept. `distance_km` is from the shop's yard."""

    name = models.CharField(max_length=64)
    region = models.CharField(max_length=64)
    lat = models.FloatField()
    lon = models.FloatField()
    distance_km = models.PositiveIntegerField()

    def __str__(self):
        return "%s, %s" % (self.name, self.region)


class Profile(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="profile")
    display_name = models.CharField(max_length=64)
    avatar = models.ImageField(upload_to="avatars/", blank=True)
    breed = models.ForeignKey(Breed, null=True, blank=True, on_delete=models.SET_NULL, related_name="fans",
                              help_text="The breed you identify with")
    location = models.ForeignKey(Location, null=True, blank=True, on_delete=models.SET_NULL, related_name="people")
    bio = models.CharField(max_length=280, blank=True)


class Goat(models.Model):
    SEXES = [("F", "Doe"), ("M", "Buck")]

    tag = models.CharField(max_length=16, unique=True)
    name = models.CharField(max_length=32)
    breed = models.ForeignKey(Breed, on_delete=models.PROTECT, related_name="goats")
    sex = models.CharField(max_length=1, choices=SEXES)
    birth_date = models.DateField()
    color = models.CharField(max_length=24)
    weight_kg = models.DecimalField(max_digits=6, decimal_places=1)
    origin = models.CharField(max_length=64)  # country it was born in
    location = models.ForeignKey(Location, on_delete=models.PROTECT, related_name="goats")
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="goats")
    for_sale = models.BooleanField(default=False, db_index=True)
    price = models.DecimalField(max_digits=10, decimal_places=2)
    description = models.TextField()

    def __str__(self):
        return "%s (%s)" % (self.name, self.tag)


class Offer(models.Model):
    """One user asking another for a goat, for money, another goat, or both."""

    STATUSES = [("open", "open"), ("accepted", "accepted"), ("declined", "declined"),
                ("withdrawn", "withdrawn")]

    goat = models.ForeignKey(Goat, on_delete=models.CASCADE, related_name="offers")
    buyer = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="offers_made")
    seller = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="offers_received")
    swap_goat = models.ForeignKey(Goat, null=True, blank=True, on_delete=models.CASCADE, related_name="swap_offers")
    amount = models.DecimalField(max_digits=10, decimal_places=2, null=True, blank=True)
    message = models.CharField(max_length=200, blank=True)
    status = models.CharField(max_length=16, choices=STATUSES, default="open", db_index=True)
    created = models.DateTimeField()


class Transfer(models.Model):
    """A completed trade: the goat moved from one owner to another."""

    goat = models.ForeignKey(Goat, on_delete=models.CASCADE, related_name="transfers")
    from_user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="sold")
    to_user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="bought")
    price = models.DecimalField(max_digits=10, decimal_places=2)
    swap = models.BooleanField(default=False)
    created = models.DateTimeField()


class Review(models.Model):
    breed = models.ForeignKey(Breed, on_delete=models.CASCADE, related_name="reviews")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="reviews")
    rating = models.PositiveSmallIntegerField()
    body = models.TextField()
    created = models.DateTimeField()
