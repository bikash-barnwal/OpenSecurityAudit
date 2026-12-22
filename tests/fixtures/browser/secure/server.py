from django.http import HttpResponse

HEADERS = {"Content-Security-Policy": "frame-ancestors 'none'"}


def transfer(request):
    move(request.user, request.POST["to"])
    return HttpResponse("ok")
