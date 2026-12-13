"""URL routes for manager seller review APIs."""

from django.urls import path

from manager.views import (
    ApproveSellerView,
    RejectSellerView,
    SellerDetailView,
    SellerListView,
)

app_name = "manager"

urlpatterns = [
    path("sellers/", SellerListView.as_view(), name="seller-list"),
    path("sellers/<int:seller_id>/", SellerDetailView.as_view(), name="seller-detail"),
    path(
        "sellers/<int:seller_id>/approve/",
        ApproveSellerView.as_view(),
        name="seller-approve",
    ),
    path(
        "sellers/<int:seller_id>/reject/",
        RejectSellerView.as_view(),
        name="seller-reject",
    ),
]
