import io

from django import forms
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.models import User
from django.core.files.uploadedfile import InMemoryUploadedFile
from PIL import Image

from shop.models import Breed, Location, Profile

AVATAR_PX = 256


class RegisterForm(UserCreationForm):
    display_name = forms.CharField(max_length=64)
    breed = forms.ModelChoiceField(Breed.objects.order_by("name"), required=False,
                                   label="Breed you identify with")

    class Meta(UserCreationForm.Meta):
        model = User
        fields = ("username",)


class ProfileForm(forms.ModelForm):
    location = forms.ModelChoiceField(Location.objects.order_by("name"), required=False)

    class Meta:
        model = Profile
        fields = ("display_name", "avatar", "breed", "location", "bio")
        labels = {"breed": "Breed you identify with"}
        widgets = {"bio": forms.Textarea(attrs={"rows": 3})}

    def clean_avatar(self):
        f = self.cleaned_data.get("avatar")
        if not f or not hasattr(f, "content_type"):
            return f
        img = Image.open(f)
        img = img.convert("RGB")
        side = min(img.size)
        left = (img.width - side) // 2
        top = (img.height - side) // 2
        img = img.crop((left, top, left + side, top + side)).resize((AVATAR_PX, AVATAR_PX))
        out = io.BytesIO()
        img.save(out, "JPEG", quality=85)
        name = "%s.jpg" % self.instance.user.username
        return InMemoryUploadedFile(out, "avatar", name, "image/jpeg", out.tell(), None)


class OfferForm(forms.Form):
    amount = forms.DecimalField(max_digits=10, decimal_places=2, required=False, min_value=0)
    swap_goat = forms.ChoiceField(required=False, label="Offer one of your goats")
    message = forms.CharField(max_length=200, required=False)

    def __init__(self, *args, my_goats=(), **kw):
        super().__init__(*args, **kw)
        self.fields["swap_goat"].choices = [("", "-- none --")] + [(g.tag, "%s (%s)" % (g.name, g.tag))
                                                                    for g in my_goats]

    def clean(self):
        d = super().clean()
        if not d.get("amount") and not d.get("swap_goat"):
            raise forms.ValidationError("Offer some money, one of your goats, or both.")
        return d
