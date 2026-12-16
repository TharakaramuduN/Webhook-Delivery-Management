from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from workspaces.authentication import CustomAuthentication


class WorkspaceMeView(APIView):
    """Return details for the workspace authenticated by the X-API-Key header."""

    authentication_classes = [CustomAuthentication]
    permission_classes = [IsAuthenticated]

    def get(self, request):
        workspace = request.auth.workspace
        return Response(
            {
                "id": str(workspace.id),
                "name": workspace.name,
            }
        )
