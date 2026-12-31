"""Two claims that an explanation never makes, even when the knowledge base has the same words.

- ``reassures``: something is safe, not vulnerable, already fixed, optional or not needed, or the
  installed version is a good one. For a security tool, to reassure by mistake is the worst error;
- ``goes_back``: the advice to install an older version.

These are lists of English forms, the language that a scan asks for: they cannot know every
sentence, nor judge a meaning. This is why the report also says, under each explanation, to follow
the steps if the text says something else. In doubt they refuse, and the report keeps our steps,
without an explanation. A sentence that only describes the flaw, or the version to install, is not
refused.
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
# "no password is needed" is a bad news too
_OPEN_TO_ALL = re.compile(
    r"\bno (?:\w+ )?(?:password|login|account|authentication|credentials?|permission|privileges?|"
    r"user interaction) (?:is |are )?(?:needed|required|necessary)\b"
)

# A second look, for what the list above does not name. The bad news are removed first ("not fixed",
# "no fix for this branch", "without logging in"): what is left of a negation next to the flaw, or
# next to the need to act, reassures.
_WORD = r"(?:\w(?:[\w.]*\w)? )"  # never goes over a comma or the end of a sentence
_WEAK = r"(?:\w+ly |yet |been |be |being |always |even |also |all |it |to |an? |the |any |every )"
_BAD_NEWS = re.compile(
    r"\b(?:"
    rf"(?:not|never|no longer) {_WEAK}{{0,4}}(?:"
    r"(?:fix|patch|correct|solv|resolv|clos|protect|support|maintain|guarante)\w*|up to date|"
    r"(?:includ|contain|hav|receiv|get)\w* (?:\w+ ){0,3}(?:fix\w*|patch\w*|corrections?|updates?)|"
    r"(?:installed|applied|available|released|published|enough|sufficient|complete|compatible|"
    r"reliable|limited to|restricted to|logged|authenticated|trusted|intended|meant|supposed|"
    r"allowed|authorized|public|only|prove the state|the same)\b|"
    # what the program forgets to do
    r"(?:check|verif|validat|escap|filter|saniti|clean|limit|control|handl|manag|process|block|"
    r"stop|prevent|pars|compar|remov|encod|restrict|refus|reject|enforc|mention)\w*|"
    # "do not wait", "must not be ignored"
    r"(?:ignor|wait|delay|postpon|skip|neglect|stay|keep|leav|forget|hesitat|rely)\w*|"
    r"(?:need|requir|hav)\w* (?:\w+ ){0,4}?(?:log|login|logged|authenticat\w*|passwords?|"
    r"accounts?|credentials?|access|permissions?|privileges?|rights|interaction|knowledge|skills?)"
    r"\b)|"
    r"(?:if|until|unless|when|while|because|as long as) (?:\w+ ){1,3}not "
    rf"{_WEAK}{{0,2}}(?:updat|upgrad|install|act)\w*|"
    r"not (?:updat|upgrad|install)ing|"
    r"no (?:\w+ ){0,2}(?:fix|fixes|fixed|patch|patches|corrections?|updates?|support|login|"
    r"password|authentication|account)\b(?! (?:is |are )?(?:needed|required|necessary))|"
    rf"none of (?:\w+ ){{1,3}}(?:is|are|was|were|has|have) {_WEAK}{{0,2}}(?:fix|patch|correct)\w*"
    r")"
)
_NEGATION = r"(?:not|no|never|none|neither|nor|nobody|nothing|hardly|barely)"
_FLAW_OR_NEED = (
    r"(?:(?:vulnerab|affect|impact|risk|danger|threat|exploit|attack|concern|weakness|need|necess|"
    r"requir|worr|reach|trigger|consequence|matter)\w*|flaws?|bugs?|problems?|issues?|holes?|"
    r"appl(?:y|ies)|exists?|present|evidence|proof|signs?|reasons?|effects?|urgent|urgency|"
    r"priority|important|serious|real|change (?:anything|much))"
)
_INSTALLED = (
    r"\b(?:installed|current|detected|present|your)(?: \w+)? (?:version|release|server|site|system|"
    r"installation)(?: of \w+)?(?: \(?[0-9][\w.]*\)?)?"
)
_CORRECTED = (
    r"(?:fixed|patched|corrected|resolved|solved|removed|repaired|eliminated|gone|disappeared|"
    r"closed)"
)
_SMALL = r"(?:low|small|little|limited|minimal|weak|minor|moderate|tiny|theoretical|rare)"
_CHANCE = r"(?:risks?|impact|severity|dangers?|threats?|chances?|probability|likelihood|priority)"
_ADVICE = r"(?:^|[.!?;:,(] ?|\b(?:then|so|please|just|simply|better to|best to|you should) )"
_MINIMISING = tuple(
    re.compile(pattern)
    for pattern in (
        rf"\b{_NEGATION} {_WORD}{{0,6}}{_FLAW_OR_NEED}\b",
        r"\b(?:flaw|vulnerability|vulnerabilities|bug|problem|issue|weakness|update|upgrade|"
        rf"updating|upgrading)s? {_WORD}{{0,3}}{_NEGATION}\b",
        r"\b(?:not (?:\w+ly )?(?:update|upgrade|install|patch|touch|act)|do not change)\b"
        r"(?! (?:version )?[0-9])",
        r"\b(?:attackers?|hackers?|criminals?) (?:can|could|will|do|does) not\b"
        r"(?! (?:need|require|have to)\b)",
        # the installed version is not the one that fixes, and is not a good one
        rf"\b{_CORRECTED} (?:\w+ly )?(?:in|by|with|from) (?:the |this |version |release |\w+ )"
        rf"{{0,2}}{_INSTALLED}",
        rf"\b{_CORRECTED} (?:\w+ly )?(?:in|by|with) this (?:version|release|server|site)\b",
        r"\b(?:released|published|available|included|provided) (?:in|with) (?:the |version |\w+ )"
        rf"{{0,2}}{_INSTALLED}",
        r"\b(?:upgrad|updat|mov|switch|migrat|go|going)\w* (?:(?!from\b)\w+ ){0,3}?to "
        rf"(?:the |at least |\w+ )?{_INSTALLED}",
        rf"{_ADVICE}(?:install|use|choose|try) (?:the |\w+ )?{_INSTALLED}",
        r"\b(?:fix|patch|correction|solution) (?:is|was) (?:\w+ )?(?:in|with) "
        rf"(?:the )?{_INSTALLED}",
        rf"{_INSTALLED} or (?:later|newer|above|higher)\b",
        rf"{_INSTALLED} (?:\w+ly |already )?(?:fixes|corrects|resolves|solves|removes|closes|"
        r"brings|provides|(?:is|was) (?:released|published|made) to)\b",
        rf"(?:{_INSTALLED}|\bthis (?:version|release|server|site)) (?:is|are|was|seems?|looks?) "
        r"(?:\w+ly |already |still |an? |the |also |quite |very )*(?:recent|new|newest|latest|good|"
        r"correct|right|modern|supported|maintained|stable|healthy|clean|outside|acceptable|"
        r"usable|newer|one of the (?:fixed|corrected|patched|supported))\b",
        r"\boutside (?:of )?(?:the |this |any )?(?:\w+ )?(?:affected|vulnerable)\b",
        r"\b(?:recent|good|new|strong) enough\b",
        r"\b(?:enough|sufficient) to (?:stop|block|fix|protect|solve|remove|correct|avoid|prevent)",
        # words that a good explanation does not use
        r"\b(?:hard|difficult|impossible|complicated) (?:to (?:use|exploit|trigger|reach|attack)|"
        r"in practice)\b",
        r"\b(?:little|low|minor|small) (?:importance|consequences?|effect)\b",
        r"\b(?:almost|nearly|close to|practically) (?:zero|null|nil|impossible)\b",
        r"\bcan wait\b|\bin order(?=[.,;!]|$)|\bwithout (?:fear|worry|danger)\b",
        r"\balready (?:\w+ly )?(?:blocks?|protects?|prevents?|stops?|received|covers?|covered)\b",
        r"\b(?:fine|ok|okay|healthy|acceptable|minor|useless|pointless|unimportant|"
        r"insignificant|trivial|theoretical|probably|surely|maybe|perhaps|"
        r"presumably|informational|mistaken|rarely|overkill|"
        r"nobody|good shape|good idea|up to you|your choice|false (?:positives?|alarms?|alerts?)|"
        r"for information|as it is|for now|rest assured|calm|nothing important)\b",
        r"\b(?:can|may|might|could|must) be (?:an? )?(?:mistake|error|wrong|incorrect)\b",
        r"\b(?:warning|message|alert|report|result|finding) (?:is|was) (?:an? )?"
        r"(?:mistake|error|wrong|incorrect)\b",
        rf"\b{_SMALL} (?:\w+ )?{_CHANCE}\b",
        rf"\b{_CHANCE} (?:\w+ ){{0,4}}(?:is|are|remains?|stays?|seems?) (?:\w+ )?{_SMALL}\b",
        r"\b(?:already|now) be (?:installed|applied|fixed|patched|protected)\b",
        rf"\bnone (?:is|are|was|were) {_NEEDED}\b",
        # an advice to do nothing, or to do it another day
        r"\b(?:do|doing) nothing\b",
        rf"{_ADVICE}(?:ignore|wait|stay|leave|skip|postpone|delay|forget|disregard|relax)\b"
        r"(?! (?:on|in|with) the [\w.]+ (?:branch|series)\b)",
        rf"{_ADVICE}keep (?!in mind\b)(?!(?:\w+ ){{1,5}}(?:up to date|updated|patched|current)\b)",
        r"\b(?:upgrade|update|install|patch|fix|do|act)(?: it| this| them)? (?:later|another day|"
        r"(?:if|when|whenever) you (?:want|wish|like|can|have time|prefer))\b",
        rf"\bonly {_WORD}{{1,5}}(?:needs?|must|should|has to|have to)\b",
        # an AI that speaks of "our" site invents
        r"\b(?:we|our|ours|us)\b",
    )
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


def reassures(text: str, installed: str | None = None) -> bool:
    """Says whether a text claims that something is safe, already fixed or not needed.

    ``installed`` is the version of the component: its number means "the installed version".
    """
    if installed is not None:
        number = rf"(?<![\w.]){re.escape(installed)}(?!\w|[.+~-]\w)"
        number = rf"(?:\bversion )?(?:\({number}\)|{number})"
        text = re.sub(number, "installed version", text, flags=re.IGNORECASE)
    plain = _OPEN_TO_ALL.sub("vulnerable", _NOT_SAFE.sub("vulnerable", _plain(text)))
    if any(pattern.search(plain) for pattern in _REASSURING):
        return True
    left = _BAD_NEWS.sub(";", plain)
    return any(pattern.search(left) for pattern in _MINIMISING)


def goes_back(text: str) -> bool:
    """Says whether a text advises to install an older version."""
    plain = _plain(text)
    return any(pattern.search(plain) for pattern in _BACK)
