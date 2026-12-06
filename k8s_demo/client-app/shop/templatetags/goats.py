import datetime
import hashlib

from django import template
from django.utils.html import format_html
from django.utils.safestring import mark_safe

register = template.Library()

COAT = {
    "white": "#f4f1ea", "cream": "#efe3c6", "tan": "#d2b48c", "chamois": "#b5835a", "red": "#a8432f",
    "brown": "#7b4b2a", "chocolate": "#4e2e1e", "black": "#2b2b2b", "grey": "#9a9a9a", "spotted": "#c9a27a",
    "pied": "#e6d7c3", "roan": "#b07a6a", "buckskin": "#c19a5b", "two-tone": "#8c6a4a",
}

GOAT = """<svg class="goat-art" viewBox="0 0 120 90" role="img" aria-label="goat">
<rect class="goat-bg" width="120" height="90" rx="10"/>
<ellipse cx="60" cy="50" rx="30" ry="17" fill="{coat}"/>
<rect x="38" y="60" width="5" height="20" rx="2" fill="{coat}"/><rect x="47" y="61" width="5" height="19" rx="2" fill="{coat}"/>
<rect x="68" y="61" width="5" height="19" rx="2" fill="{coat}"/><rect x="77" y="60" width="5" height="20" rx="2" fill="{coat}"/>
<path d="M30 44 l-6 -8 l7 3 z" fill="{coat}"/>
<ellipse cx="90" cy="34" rx="11" ry="9" fill="{coat}"/>
<path d="M86 26 q-4 -12 4 -16" stroke="{horn}" stroke-width="3" fill="none" stroke-linecap="round"/>
<path d="M92 26 q2 -11 10 -13" stroke="{horn}" stroke-width="3" fill="none" stroke-linecap="round"/>
<ellipse cx="82" cy="33" rx="6" ry="3" fill="{coat}" transform="rotate(-25 82 33)"/>
<path d="M97 41 q1 8 -3 11 q-2 -5 -1 -10z" fill="{horn}"/>
<circle cx="93" cy="32" r="1.6" fill="#222"/>
</svg>"""


@register.simple_tag
def goat_art(goat):
    coat = COAT.get(goat.color, "#c9a27a")
    return mark_safe(GOAT.format(coat=coat, horn="#5b4636"))


@register.simple_tag
def avatar(user, size=40):
    """The user's uploaded picture, or their initials on their breed's colour."""
    p = getattr(user, "profile", None)
    if p and p.avatar:
        return format_html('<img class="avatar" src="{}" width="{}" height="{}" alt="">', p.avatar.url, size, size)
    name = (p.display_name if p else user.username) or user.username
    initials = "".join(w[0] for w in name.split()[:2]).upper()
    if p and p.breed_id:
        color = p.breed.color
    else:
        color = "#" + hashlib.md5(user.username.encode()).hexdigest()[:6]
    return format_html(
        '<span class="avatar avatar-initials" style="width:{0}px;height:{0}px;background:{1};font-size:{2}px">{3}</span>',
        size, color, int(size * 0.4), initials)


@register.filter
def age(birth_date):
    days = (datetime.date.today() - birth_date).days
    if days < 365:
        return "%d months" % max(1, days // 30)
    years = days // 365
    if years == 1:
        return "1 year"
    return "%d years" % years


@register.filter
def display(user):
    p = getattr(user, "profile", None)
    if p and p.display_name:
        return p.display_name
    return user.username
