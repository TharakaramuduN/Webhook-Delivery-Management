from django.urls import path

from workspaces.views import WorkspaceMeView

urlpatterns = [
    path("me/", WorkspaceMeView.as_view(), name="workspace-me"),
]
