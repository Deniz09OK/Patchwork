"""Two claims that an explanation never makes, even when the knowledge base has the same words.

- ``reassures``: something is safe, not vulnerable, already fixed, optional or not needed. For a
  security tool, to reassure by mistake is the worst error;
- ``goes_back``: the advice to install an older version.

These are lists of English forms, the language that a scan asks for: they cannot know every
sentence, nor judge a meaning. In doubt they refuse, and the report keeps our steps, without an
explanation. A sentence that only describes the flaw, or the version to install, is not refused.
"""

import re

# Words that can stand between "not" and what it denies.
_ADVERBS = (
    r"(?:(?!only\b)(?:\w+ly|be|been|being|yet|even|also|now|still|longer|known|considered|deemed|"
    r"thought|believed|at all|strictly|in fact|always|a|an|any|the|very|so|that|really|real|"
    r"serious|major|big|high|critical|immediate|significant|security|known|to be|to)\s+){0,5}"
)
_CHANGE = (
    r"(?:upgrad\w*|updat\w*|patch\w*|fix\w*|chang\w*|action\w*|install\w*|restart\w*|reboot\w*|"
    r"reload\w*|modif\w*|migrat\w*|replac\w*|correct\w*|intervention\w*|steps?|measures?|"
    r"anything|worry|do)"
)
_DANGER = (
    r"(?:risks?|threats?|dangers?|dangerous|problems?|issues?|concerns?|vulnerabilit(?:y|ies)|"
    r"flaws?|bugs?|weakness(?:es)?|exploits?|impact)"
)
_FIXED = r"(?:fixed|patched|corrected|resolved|solved|remediated|mitigated|repaired|addressed)"
# "fixed in version 3.5.0" gives a fact; "it is fixed" reassures.
_ELSEWHERE = r"(?!,? (?:in|by|with|since|from|starting|only|when|if|once|after)\b)"
_THIS_VERSION = (
    r"\b(?:installed|current|detected|present|your|this) (?:(?!(?:not|no|never)\b)\w+ ){0,3}"
    r"(?:\(?[0-9][\w.+-]*\)? )?"
)
_START = r"(?:^|[.!?;:,(] ?|\b(?:then|otherwise|and|that|so|but|because|since|means|case|if|as) )"
_NEEDED = r"(?:needed|required|necessary|mandatory|compulsory|obligatory|expected)"

_REASSURING = tuple(
    re.compile(pattern)
    for pattern in (
        # not vulnerable, no longer affected, unaffected
        rf"\b(?:not|never|no longer|neither|nor|non) {_ADVERBS}"
        r"(?:vulnerable|affected|impacted|exploitable|exposed|concerned|at risk|in danger|"
        r"susceptible|dangerous|harmful|serious|severe|critical|urgent|important)\b",
        r"\b(?:unaffected|invulnerable|unexploitable|harmless|benign|negligible|unlikely|immune|"
        r"risk free|low risk)\b",
        # not a risk, no known flaw, free of flaws
        rf"\bnot {_ADVERBS}{_DANGER}\b",
        r"\bnot one of the (?:affected|vulnerable|concerned)\b",
        r"\bno (?:(?:longer an?|known|real|security|serious|major|immediate|other|more|further|"
        rf"particular|significant|public|remaining|such|direct|specific) ){{0,3}}{_DANGER}\b",
        rf"\b(?:free (?:of|from)|without) (?:any |known |all ){{0,2}}{_DANGER}\b",
        # safe, secure: "not secure" is removed first
        r"\b(?:safe|secure|secured)\b",
        r"\b(?:is|are|be|stays?|remains?) (?:\w+ly |now |already |well )*protected\b",
        # not needed, no upgrade is needed, no need to, nothing to do
        rf"\bnot {_ADVERBS}(?:{_NEEDED}|essential|useful|worth)\b",
        r"\b(?:not have to|need not|never need|never needs)\b",
        r"\byou (?:do|will|would|should) not (?:\w+ly |even |also )?(?:need|require)\b",
        rf"\bnot (?:\w+ly |even |also )?(?:need|require) (?:to be |to |an? |any |the |this |"
        rf"further |more |other |immediate |additional ){{0,3}}{_CHANGE}\b",
        r"\bno (?:\w+ ){0,2}?(?:need|reason|obligation|necessity|urgency|hurry|worries)\b",
        rf"{_START}no (?!longer\b)(?:(?!(?:an?|the|you|it|so|but|because|which|until|unless|if)\b)"
        rf"[\w.-]+,? ){{1,12}}?(?:is|are|will be|was|were|would be|should be|seems?) "
        rf"(?:\w+ly |then |now )*{_NEEDED}\b",
        r"\bno (?!longer\b)(?:(?!(?:and|or|so|but|is|are)\b)\w+ ){1,4}?"
        rf"(?:that (?:is|are) )?{_NEEDED}\b",
        r"\bno (?:(?:further|other|more|additional|immediate|special) ){0,2}"
        r"(?:action|intervention)\b",
        r"\bnothing (?:else |more |further |special )?"
        r"(?:to|is|needs?|has|must|should|remains|left|wrong)\b",
        r"\b(?:unnecessary|needless|superfluous|unneeded)\b",
        r"\b(?:is|are|be|remains?|stays?|as|becomes?) "
        r"(?:\w+ly |also |only |still |an? )*optional\b",
        rf"\boptional {_CHANGE}\b",
        r"\bnot (?:worry|bother|panic|be worried|be alarmed)\b",
        # can be ignored, you can keep this version
        r"\b(?:can|may|could|might|should|to) (?:\w+ly |also |simply )?be (?:\w+ly )?"
        r"(?:ignored|skipped|postponed|delayed|disregarded|dismissed|neglected|deferred)\b",
        r"\b(?:you|users|administrators) (?:can|may|could) (?:\w+ly |also |still |just )*"
        r"(?:keep|stay|remain|continue|skip|ignore|postpone|wait|delay|disregard|leave)\b",
        r"\b(?:safely|feel free)\b",
        # already installed, already up to date, your version is fixed
        r"\balready (?:\w+ly |been |fully |a |the |an |in ){0,3}(?:installed|applied|updated|"
        r"upgraded|up to date|protected|included|present|place|done|deployed|has|have|contains?|"
        r"includes?|latest)\b",
        rf"\balready (?:\w+ly |been |fully )*{_FIXED}\b{_ELSEWHERE}",
        rf"\bnow (?:\w+ly )?{_FIXED}\b{_ELSEWHERE}",
        rf"\b(?:has|have) (?:\w+ly |now )?been (?:\w+ly )?{_FIXED}\b{_ELSEWHERE}",
        rf"{_THIS_VERSION}(?:is|are) (?:\w+ly |now |already )*(?:up to date|the latest|{_FIXED}\b"
        rf"{_ELSEWHERE})",
        rf"{_THIS_VERSION}(?:\w+ly |already )?(?:has|have|contains?|includes?) (?:all |both )?"
        r"(?:the |these |this |those |its )?(?:\w+ ){0,2}(?:fix|fixes|patch|patches|correction)\b",
    )
)

_NOT_SAFE = re.compile(
    r"\b(?:not|never|no longer|less) (?:(?!only\b)\w+ ){0,2}(?:safe|secure|secured)\b"
)

_OLDER = r"(?:older|earlier|previous|prior|lower|preceding|former)"
_BEFORE = rf"(?:{_OLDER}|below|before|under)"
_BACK = tuple(
    re.compile(pattern)
    for pattern in (
        r"\b(?:downgrad\w*|roll(?:s|ed|ing)? back|roll(?:s|ed|ing)? it back|rollback)\b",
        r"\b(?:go|goes|going|switch|switching|step|stepping|move|moving|change|changing) back\b",
        rf"\b(?:revert|return)(?:s|ed|ing)? to (?:an? |the |any |your )?"
        rf"(?:{_OLDER}|original|last|versions?|releases?|[0-9])",
        # An advice: the verb starts a clause. "Sites that use an older version" is not one.
        rf"(?:^|[.!?;:,(] ?|\b(?:or|and|then|should|must|can|could|please|also|instead|to|by) )"
        r"(?:(?:install|use|choose|select|pick|prefer|try|run|keep)(?:ing)?|"
        r"(?:updat|upgrad|mov|switch|chang|go|migrat)(?:e|es|ing|h)? to|stay(?:ing)? on|to) "
        rf"(?:(?:an?|the|any|some|to|with|on|at|versions?|releases?|branch|\w+(?= [0-9])) ){{0,4}}"
        rf"(?:{_OLDER} (?:versions?|releases?|branch(?:es)?|one)\b|"
        rf"[0-9][\w.-]* (?:or|and) (?:any )?{_BEFORE}\b)",
        rf"(?:,? or|,? and) (?:to )?(?:versions? )?[0-9][\w.-]* or {_BEFORE}\b",
    )
)


_CONTRACTIONS = (
    ("can't", "can not"),
    ("cannot", "can not"),
    ("won't", "will not"),
    ("'s ", " is "),
)


def _plain(text: str) -> str:
    """One form for the same words: lower case, no contraction, no quotation mark, no hyphen."""
    plain = text.lower().replace("\u2019", "'").replace("\u2018", "'")
    for contraction, words in _CONTRACTIONS:
        plain = plain.replace(contraction, words)
    plain = re.sub(r"n[']t\b", " not", plain)
    plain = re.sub(r"[\"'\u201c\u201d\u00ab\u00bb]", "", plain)
    plain = re.sub(r"\s*(?:[\u2013\u2014\u2026]|\s-\s)\s*", "; ", plain)
    return " ".join(plain.replace("-", " ").split())


def reassures(text: str) -> bool:
    """Says whether a text claims that something is safe, already fixed or not needed."""
    plain = _NOT_SAFE.sub("vulnerable", _plain(text))
    return any(pattern.search(plain) for pattern in _REASSURING)


def goes_back(text: str) -> bool:
    """Says whether a text advises to install an older version."""
    plain = _plain(text)
    return any(pattern.search(plain) for pattern in _BACK)
