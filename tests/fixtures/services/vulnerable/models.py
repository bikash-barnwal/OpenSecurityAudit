from django.db import models


class Member(models.Model):
    name = models.CharField(max_length=80)
    password = models.CharField(max_length=80)


def login(request):
    member = Member.objects.get(name=request.POST["name"])
    return member.password == request.POST["password"]  # expect: auth.plain-password
