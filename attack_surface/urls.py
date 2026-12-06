from django.urls import path

from . import views

app_name = "attack_surface"
urlpatterns = [
    path("", views.index, name="index"),
    path("scopes/new/", views.scope_form, name="create"),
    path("scopes/<uuid:scope_id>/", views.scope_detail, name="scope"),
    path("scopes/<uuid:scope_id>/edit/", views.scope_form, name="edit"),
    path("scopes/<uuid:scope_id>/delete/", views.delete_scope, name="delete"),
    path("scopes/<uuid:scope_id>/queue/", views.queue, name="queue"),
    path("scopes/<uuid:scope_id>/test/", views.test_connections, name="test_connections"),
    path("scopes/<uuid:scope_id>/toggle/", views.toggle, name="toggle"),
    path("runs/<uuid:run_id>/", views.run_detail, name="run"),
    path("assets/<uuid:asset_id>/", views.asset_detail, name="asset"),
    path("assets/<uuid:asset_id>/links/<int:link_id>/remove/", views.unlink, name="unlink"),
]
