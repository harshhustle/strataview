from django.urls import path

from .views import announce

urlpatterns = [path("announce/", announce)]
