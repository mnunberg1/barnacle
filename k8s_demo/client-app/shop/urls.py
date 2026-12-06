from django.conf import settings
from django.contrib.auth import views as auth
from django.urls import path, re_path
from django.views.static import serve

from shop import views

urlpatterns = [
    path("", views.home, name="home"),
    path("goats/", views.goat_list, name="goats"),
    path("goats/<str:tag>/", views.goat_detail, name="goat"),
    path("goats/<str:tag>/buy/", views.goat_buy, name="goat_buy"),
    path("goats/<str:tag>/offer/", views.goat_offer, name="goat_offer"),
    path("breeds/", views.breed_list, name="breeds"),
    path("breeds/<slug:slug>/", views.breed_detail, name="breed"),
    path("u/<str:username>/", views.person, name="person"),
    path("herd/", views.herd, name="herd"),
    path("herd/<str:tag>/", views.herd_update, name="herd_update"),
    path("offers/", views.offers, name="offers"),
    path("offers/<int:pk>/<str:action>/", views.offer_action, name="offer_action"),
    path("account/", views.account, name="account"),
    path("register/", views.register, name="register"),
    path("login/", auth.LoginView.as_view(), name="login"),
    path("logout/", auth.LogoutView.as_view(), name="logout"),
    path("reports/leaderboard/", views.leaderboard, name="leaderboard"),
    path("reports/traders/", views.traders, name="traders"),
    path("reports/", views.reports, name="reports"),
    path("reports/breeds/<slug:slug>/", views.breed_stats, name="breed_stats"),
    path("reports/purpose/<str:purpose>/", views.purpose_board, name="purpose_board"),
    path("reports/regions/", views.regions, name="regions"),
    path("reports/origins/", views.origins, name="origins"),
    path("reports/ratings/", views.ratings, name="ratings"),
    path("reports/prices/", views.prices, name="prices"),
    path("search/", views.search, name="search"),
    re_path(r"^media/(?P<path>.*)$", serve, {"document_root": settings.MEDIA_ROOT}),
]
