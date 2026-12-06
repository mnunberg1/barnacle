from django.db import transaction
from django.utils import timezone

from shop.models import Goat, Offer, Transfer


def move(goat, to_user, price, swap):
    Transfer.objects.create(goat=goat, from_user_id=goat.owner_id, to_user=to_user, price=price,
                            swap=swap, created=timezone.now())
    goat.owner = to_user
    goat.for_sale = False
    goat.save(update_fields=["owner", "for_sale"])
    Offer.objects.filter(goat=goat, status="open").update(status="declined")


def buy(goat_id, user):
    """Buys a goat that is for sale at its price. @return the goat, or None if it is not available"""
    with transaction.atomic():
        goat = Goat.objects.select_for_update().get(pk=goat_id)
        if not goat.for_sale or goat.owner_id == user.id:
            return None
        move(goat, user, goat.price, False)
        return goat


def accept(offer_id, user):
    """The seller accepts an offer: the goat (and any swap goat) change hands."""
    with transaction.atomic():
        offer = Offer.objects.select_for_update().select_related("goat", "swap_goat").get(pk=offer_id)
        if offer.seller_id != user.id or offer.status != "open" or offer.goat.owner_id != user.id:
            return False
        swap = offer.swap_goat
        if swap and swap.owner_id != offer.buyer_id:
            offer.status = "declined"
            offer.save(update_fields=["status"])
            return False
        offer.status = "accepted"
        offer.save(update_fields=["status"])
        move(offer.goat, offer.buyer, offer.amount or 0, swap is not None)
        if swap:
            move(swap, user, 0, True)
        return True
