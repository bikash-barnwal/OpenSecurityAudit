from django.conf import settings
from django.views.decorators.csrf import csrf_exempt
from django.http import HttpResponse

HEADERS = {"Content-Security-Policy": "frame-ancestors *"}  # expect: client.frame-any


@csrf_exempt
def transfer(request):  # expect: client.csrf-off
    move(request.user, request.POST["to"])
    return HttpResponse("ok")
