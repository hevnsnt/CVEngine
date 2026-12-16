"""The Overview's Live discovery card has a "Full screen" link at its bottom right that opens the live graph page for the same scope."""
from pathlib import Path

from django.template import Context, Template
from django.test import SimpleTestCase
from django.urls import reverse

WEB = Path(__file__).resolve().parent.parent
TEMPLATE = (WEB / 'cveFeed' / 'templates' / 'cveFeed' / 'dashboard.html').read_text()
CSS = (WEB / 'static' / 'cve' / 'cve.css').read_text()


class FullScreenLinkTests(SimpleTestCase):
    def link_line(self):
        start = TEMPLATE.index('id="d-full"')
        return TEMPLATE[TEMPLATE.rindex('<a ', 0, start):TEMPLATE.index('</a>', start) + 4]

    def test_the_link_sits_after_the_counts_inside_the_card_footer_and_reads_full_screen(self):
        card = TEMPLATE[TEMPLATE.index('class="card discovery"'):TEMPLATE.index('id="d-ticker"')]
        self.assertIn('class="d-foot"', card)
        self.assertLess(card.index('id="d-counts"'), card.index('id="d-full"'))
        self.assertIn('>Full screen</a>', self.link_line())

    def test_it_opens_the_graph_page_for_the_project_in_view(self):
        rendered = Template(self.link_line()).render(Context({'slug': 'acme web'}))
        self.assertIn(f'href="{reverse("cve_graph")}?project=acme%20web"', rendered)
        self.assertIn(f'href="{reverse("cve_graph")}"', Template(self.link_line()).render(Context({'slug': ''})))

    def test_the_footer_takes_the_counts_grid_area_and_pushes_the_link_right(self):
        self.assertIn('.discovery>.d-foot{grid-area:counts', CSS)
        self.assertNotIn('.discovery>.counts{grid-area:counts', CSS)
        self.assertIn('.d-full{margin-left:auto', CSS)
