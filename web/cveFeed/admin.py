from django.contrib import admin

from cveFeed.models import CVEEntry, CVEMatch, ProductAlias, Triage


@admin.register(CVEEntry)
class CVEEntryAdmin(admin.ModelAdmin):
    list_display = (
        "cve_id",
        "cvss",
        "kev",
        "epss_reached",
        "exploit_db",
        "published_at",
        "title",
    )
    list_filter = ("kev", "epss_reached", "exploit_db", "severity_source")
    search_fields = ("cve_id", "title", "summary")
    ordering = ("-published_at",)
    readonly_fields = ("created_at", "synced_at")


@admin.register(CVEMatch)
class CVEMatchAdmin(admin.ModelAdmin):
    list_display = (
        "cve_entry",
        "subdomain",
        "matched_product",
        "matched_version",
        "version_in_range",
        "confidence",
        "ai_verdict",
    )
    list_filter = ("source", "version_in_range", "ai_verdict")
    search_fields = ("cve_entry__cve_id", "matched_product", "subdomain__name")
    ordering = ("-confidence",)
    readonly_fields = ("created_at", "updated_at")


@admin.register(Triage)
class TriageAdmin(admin.ModelAdmin):
    list_display = ("kind", "host", "classification", "status", "validation_status", "last_seen")
    list_filter = ("kind", "status", "classification", "validation_status")
    search_fields = ("host",)
    readonly_fields = ("created_at", "updated_at")


@admin.register(ProductAlias)
class ProductAliasAdmin(admin.ModelAdmin):
    """The product name mappings written by AI and checked by rules (docs/ALIAS-AUTHOR.md). An administrator may disable one, edit its names,
    or approve a held one; the person's name is kept on the row and the matcher reads the change on its next pass."""
    list_display = ("product", "vendor", "status", "enabled", "source", "confidence", "hosts", "kev", "cves", "updated_at")
    list_filter = ("status", "enabled", "source")
    list_editable = ("enabled",)
    search_fields = ("product", "vendor")
    readonly_fields = ("product_hash", "reasons", "dropped", "model", "prompt_version", "hosts", "cves", "kev", "recent", "attempts", "edited_by",
                       "created_at", "updated_at")
    actions = ("approve", "disable")

    def save_model(self, request, obj, form, change):
        obj.edited_by = request.user.get_username()[:150]
        if change and "aliases" in form.changed_data:
            obj.source = "admin"
        super().save_model(request, obj, form, change)

    @admin.action(description="Approve the selected held mappings")
    def approve(self, request, queryset):
        for row in queryset.filter(status="held"):
            row.status, row.edited_by = "accepted", request.user.get_username()[:150]
            row.save(update_fields=["status", "edited_by", "updated_at"])

    @admin.action(description="Disable the selected mappings")
    def disable(self, request, queryset):
        for row in queryset:
            row.enabled, row.edited_by = False, request.user.get_username()[:150]
            row.save(update_fields=["enabled", "edited_by", "updated_at"])
