# Renders the draft with kramdown-rfc and xml2rfc.
DRAFT := draft-wang-dance-key-anchors

all: $(DRAFT).txt $(DRAFT).html

$(DRAFT).xml: $(DRAFT).md
	kdrfc --xml $<

$(DRAFT).txt $(DRAFT).html: $(DRAFT).xml
	xml2rfc --text --html $<

clean:
	rm -f $(DRAFT).xml $(DRAFT).txt $(DRAFT).html
