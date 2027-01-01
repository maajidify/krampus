.PHONY: test demo demo-verbs doctor push board deploy clean

PY ?= python3
SPRITE ?= krampus
REMOTE ?= /home/sprite/app
REPO ?= ${KRAMPUS_REPO}

test:
	$(PY) -m unittest discover -v

demo:
	$(PY) -m krampus demo --stub

demo-verbs:
	$(PY) -m krampus demo --stub --audit-verbs

board:
	$(PY) -m krampus serve --port 8080

doctor:
	sprite exec -s $(SPRITE) --dir $(REMOTE) -- \
	  env KRAMPUS_REPO=$(REPO) $(PY) -m krampus doctor

push:
	tar czf - krampus demo tests scripts video README.md ARCHITECTURE.md DESIGN.md take-card.md Makefile pyproject.toml \
	  | sprite exec -s $(SPRITE) --stdin -- sh -c 'mkdir -p $(REMOTE) && tar xzf - -C $(REMOTE)'

deploy: push
	sprite exec -s $(SPRITE) --no-stdin -- sh -c \
	  'cd $(REMOTE) && sprite-env service register board --port 8080 --protocol http --restart always -- \
	   env KRAMPUS_REPO=$(REPO) python3 -m krampus serve --port 8080'

clean:
	rm -rf **/__pycache__ .pytest_cache
