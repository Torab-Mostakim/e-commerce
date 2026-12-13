"""Manager-only seller application listing, detail, and review endpoints."""

from django.utils import timezone
from django.db import transaction
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import status
from rest_framework.pagination import PageNumberPagination
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.models import SellerProfile
from accounts.otp import send_account_email
from accounts.permissions import IsManager
from accounts.schema import COMMON_ERROR_RESPONSES
from accounts.serializers import MessageResponseSerializer
from manager.serializers import (
    ReviewedSellerSerializer,
    SellerPageSerializer,
    SellerReviewSerializer,
)


class SellerPagination(PageNumberPagination):
    """Provide bounded pagination for manager seller lists."""

    page_size = 20
    page_size_query_param = "page_size"
    max_page_size = 100


class SellerListView(APIView):
    """List seller profiles with optional status filtering."""

    permission_classes = [IsAuthenticated, IsManager]
    pagination_class = SellerPagination

    @extend_schema(
        tags=["Manager"],
        summary="List seller applications",
        operation_id="manager_sellers_list",
        description="Returns a paginated, optionally status-filtered list of seller profiles.",
        parameters=[
            OpenApiParameter(
                name="status",
                type=str,
                location=OpenApiParameter.QUERY,
                enum=[value for value, _ in SellerProfile.Status.choices],
            ),
            OpenApiParameter(name="page", type=int, location=OpenApiParameter.QUERY),
            OpenApiParameter(name="page_size", type=int, location=OpenApiParameter.QUERY),
        ],
        responses={200: SellerPageSerializer, **COMMON_ERROR_RESPONSES},
    )
    def get(self, request):
        queryset = SellerProfile.objects.select_related("user").all()
        seller_status = request.query_params.get("status")
        if seller_status:
            if seller_status not in SellerProfile.Status.values:
                return Response(
                    {"detail": "Invalid seller status."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            queryset = queryset.filter(status=seller_status)

        paginator = self.pagination_class()
        page = paginator.paginate_queryset(queryset, request, view=self)
        serializer = ReviewedSellerSerializer(page, many=True)
        return paginator.get_paginated_response(serializer.data)


class SellerDetailView(APIView):
    """Retrieve a seller profile for manager review."""

    permission_classes = [IsAuthenticated, IsManager]

    @extend_schema(
        tags=["Manager"],
        summary="Get seller application",
        operation_id="manager_seller_retrieve",
        description="Returns the seller's business details and current review state.",
        responses={200: ReviewedSellerSerializer, **COMMON_ERROR_RESPONSES},
    )
    def get(self, request, seller_id):
        seller = SellerProfile.objects.select_related("user").filter(pk=seller_id).first()
        if not seller:
            return Response(
                {"detail": "Seller application not found."},
                status=status.HTTP_404_NOT_FOUND,
            )
        return Response(ReviewedSellerSerializer(seller).data, status=status.HTTP_200_OK)


class SellerReviewView(APIView):
    """Approve or reject an application and notify the seller."""

    permission_classes = [IsAuthenticated, IsManager]
    outcome = None

    def review(self, request, seller_id):
        seller = SellerProfile.objects.select_related("user").filter(pk=seller_id).first()
        if not seller:
            return Response(
                {"detail": "Seller application not found."},
                status=status.HTTP_404_NOT_FOUND,
            )

        rejection_reason = ""
        if self.outcome == SellerProfile.Status.REJECTED:
            serializer = SellerReviewSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            rejection_reason = serializer.validated_data["reason"]

        with transaction.atomic():
            seller.status = self.outcome
            seller.rejection_reason = rejection_reason
            seller.reviewed_by = request.user
            seller.reviewed_at = timezone.now()
            seller.save(
                update_fields=[
                    "status",
                    "rejection_reason",
                    "reviewed_by",
                    "reviewed_at",
                    "updated_at",
                ]
            )

        if seller.status == SellerProfile.Status.APPROVED:
            body = "Your seller application has been approved."
            subject = "Your ShareBondhon seller application was approved"
        else:
            body = f"Your seller application was rejected. Reason: {rejection_reason}"
            subject = "Your ShareBondhon seller application was rejected"
        send_account_email(subject=subject, body=body, recipient=seller.user.email)
        return Response(
            ReviewedSellerSerializer(seller).data,
            status=status.HTTP_200_OK,
        )


class ApproveSellerView(SellerReviewView):
    """Approve a seller application."""

    outcome = SellerProfile.Status.APPROVED

    @extend_schema(
        tags=["Manager"],
        summary="Approve seller",
        operation_id="manager_seller_approve",
        description="Approves the seller and sends an email notification.",
        request=None,
        responses={200: ReviewedSellerSerializer, **COMMON_ERROR_RESPONSES},
    )
    def patch(self, request, seller_id):
        return self.review(request, seller_id)


class RejectSellerView(SellerReviewView):
    """Reject a seller application and record the reason."""

    outcome = SellerProfile.Status.REJECTED

    @extend_schema(
        tags=["Manager"],
        summary="Reject seller",
        operation_id="manager_seller_reject",
        description="Rejects the seller, records the required reason, and sends an email notification.",
        request=SellerReviewSerializer,
        responses={200: ReviewedSellerSerializer, **COMMON_ERROR_RESPONSES},
    )
    def patch(self, request, seller_id):
        return self.review(request, seller_id)
