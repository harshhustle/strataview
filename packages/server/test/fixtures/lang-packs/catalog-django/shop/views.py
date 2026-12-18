from rest_framework import viewsets
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAdminUser


class ProductViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAdminUser]


@api_view(["GET"])
@permission_classes([AllowAny])
def health(request):
    ...
