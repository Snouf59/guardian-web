"""Veille réglementaire automatique de GUARDIAN.

Lit chaque jour les données ouvertes du Journal officiel (DILA, licence ouverte) et retient les textes
qui intéressent la santé et la sécurité au travail. Écrit veille.json, lu par l'application.

- Confiance « haute » : le titre vise explicitement un sujet de prévention (amiante, ERP, EPI, SPST…).
  Le texte est proposé directement aux dossiers concernés, pour analyse.
- Confiance « à vérifier » : signal faible (travail + sécurité, Code du travail, tableaux de MP…).
  Le texte attend qu'une personne le garde ou l'écarte : rien n'est diffusé sans cette vérification.
Aucune donnée client ne passe ici : seulement des textes publics.
"""
import io, json, re, sys, tarfile, time, datetime, pathlib, urllib.request

BASE = 'https://echanges.dila.gouv.fr/OPENDATA/JORF/'
SORTIE = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else 'veille.json')
JOURS_RATTRAPAGE = 60     # premier passage : on remonte deux mois
GARDER_JOURS = 400        # durée de conservation dans veille.json
UA = 'GUARDIAN-veille/1.0 (outil interne de prevention)'

# Familles de risques : mêmes libellés que l'application (js/rules.js).
F = {
    'chim': 'Produits chimiques, poussières, fumées', 'ray': 'Rayonnements', 'mach': 'Machines et outils',
    'meca': 'Manutention mécanique et engins', 'haut': 'Chutes de hauteur', 'elec': 'Électricité et autres énergies',
    'feu': 'Incendie et explosion', 'bruit': 'Bruit', 'vib': 'Vibrations', 'chal': 'Chaleur, froid, épisodes de chaleur intense',
    'bio': 'Agents biologiques', 'isol': 'Travail isolé', 'rps': 'Charge de travail, organisation, violences (RPS)',
    'ee': 'Entreprises extérieures et coactivité', 'conf': 'Espaces confinés, fouilles et ensevelissement',
    'manu': 'Manutention manuelle et postures', 'route': 'Route et déplacements professionnels',
}
# (motif, familles, confiance) : motif cherché dans le titre, sans accents ni majuscules.
REGLES = [
    (r"sante et (de la |a la )?securite au travail|protection des travailleurs contre|prevention des risques professionnels|document unique d evaluation|principes generaux de prevention", [], 'haute'),
    (r"services? de (prevention et de )?sante au travail|medecine du travail|suivi (individuel|de l etat de sante) des travailleurs", [], 'haute'),
    (r"equipements? de protection individuelle", [], 'haute'),
    (r"amiante", ['chim'], 'haute'),
    (r"agents? (chimiques|cancerogenes|mutagenes)|valeurs? limites? d exposition professionnelle|substances? (cancerogenes|reprotoxiques)", ['chim'], 'haute'),
    (r"rayonnements? ionisants|radioprotection|radon", ['ray'], 'haute'),
    (r"rayonnements? optiques|champs electromagnetiques", ['ray'], 'haute'),
    (r"agents? biologiques", ['bio'], 'haute'),
    (r"equipements? de travail|appareils? de levage|autorisation de conduite|chariots? automoteurs?", ['mach', 'meca'], 'haute'),
    (r"travaux (temporaires )?en hauteur|echafaudages?", ['haut'], 'haute'),
    (r"habilitation electrique|operations sur les installations electriques|risques? electriques?", ['elec'], 'haute'),
    (r"atmospheres? explosives?", ['feu'], 'haute'),
    (r"etablissements? recevant du public.*(securite|incendie|panique)|(securite|incendie|panique).*etablissements? recevant du public", ['feu'], 'haute'),
    (r"exposition (des travailleurs )?au bruit", ['bruit'], 'haute'),
    (r"vibrations mecaniques", ['vib'], 'haute'),
    (r"(chaleur|canicule|temperatures? extremes).*travail|travail.*(chaleur|canicule|temperatures? extremes)", ['chal'], 'haute'),
    (r"espaces? confines?", ['conf'], 'haute'),
    (r"entreprises? exterieures|coordination en matiere de securite|coordonnateurs? sps|plan general de coordination", ['ee'], 'haute'),
    (r"travailleurs? isoles?|travail isole", ['isol'], 'a verifier'),
    (r"harcelement|risques psychosociaux|violences? au travail", ['rps'], 'a verifier'),
    (r"manutentions? manuelles?|port de charges", ['manu'], 'haute'),
    (r"tableaux? de maladies professionnelles|maladies? professionnelles?", [], 'a verifier'),
    (r"accidents? du travail", [], 'a verifier'),
    (r"jeunes? travailleurs|travaux (dangereux )?reglementes", [], 'a verifier'),
]
FAIBLE = r"code du travail|conditions de travail|travailleurs.*(securite|sante|protection|exposition)|(securite|sante|protection).*travailleurs"
EXCLU = r"portant nomination|nommant|portant extension|extension d (un )?avenant|convention collective|accord collectif|election|delegation de signature|portant agrement|cessation de fonctions|tableau d avancement|concours|examen professionnel|liste d aptitude|attribution de la medaille|reconnaissance de l etat de catastrophe|recrutements?|indemnite|remuneration|statut particulier|cotisations?|dotations?|compensation en matiere|soldes pour l exercice|compte personnel de formation|formation professionnelle|apprentissage|repartition des sieges|contingent annuel|comites? sociaux|portant creation des formations specialisees|liste des comites"
# Titres qui relèvent de la prévention mais visent surtout l'indemnisation ou la fonction publique : toujours vérifiés.
DOUTE = r"allocation|cessation anticipee|fonction publique|fonctionnaires|agents publics|formations? specialisees? en matiere de sante"
NATURES = {'LOI': 'Loi', 'ORDONNANCE': 'Ordonnance', 'DECRET': 'Décret', 'ARRETE': 'Arrêté', 'DECISION': 'Décision', 'CIRCULAIRE': 'Circulaire', 'AVIS': 'Avis', 'INSTRUCTION': 'Instruction'}
NORMATIF = {'LOI', 'ORDONNANCE', 'DECRET', 'ARRETE'}


def sans_accents(s):
    import unicodedata
    s = unicodedata.normalize('NFD', s).encode('ascii', 'ignore').decode()
    return re.sub(r"[^a-z0-9]+", ' ', s.lower().replace("'", ' ').replace('’', ' ')).strip()


def classer(titre, nature, nor=''):
    """Renvoie (familles, confiance) ou None si le texte ne concerne pas la prévention."""
    t = sans_accents(titre)
    if re.search(EXCLU, t):
        return None
    fams, conf = set(), None
    for motif, fs, c in REGLES:
        if re.search(motif, t):
            fams.update(F[x] for x in fs)
            conf = 'haute' if c == 'haute' or conf == 'haute' else 'a verifier'
    if conf is None:
        if re.search(FAIBLE, t) or (nor[:3] == 'MTR' and re.search(r"securite|sante|prevention|risque", t)):
            conf = 'a verifier'
        else:
            return None
    if nature not in NORMATIF or re.search(DOUTE, t):
        conf = 'a verifier'
    return sorted(fams), conf


def tag(xml, nom):
    m = re.search(rf"<{nom}>(.*?)</{nom}>", xml, re.S)
    return re.sub(r"<[^>]+>", '', m.group(1)).strip() if m else ''


def lire_archive(data):
    """Textes d'une archive quotidienne de la DILA : un fichier XML JORFTEXT par texte."""
    out = []
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
        for m in tar:
            if not (m.isfile() and re.search(r"/TEXT/.*JORFTEXT\d+\.xml$", m.name)):
                continue
            xml = tar.extractfile(m).read().decode('utf-8', 'replace')
            ident = tag(xml, 'ID')
            titre = tag(xml, 'TITREFULL') or tag(xml, 'TITRE')
            if not ident.startswith('JORFTEXT') or not titre:
                continue
            out.append({'id': ident, 'nature': tag(xml, 'NATURE').upper(), 'nor': tag(xml, 'NOR'), 'titre': re.sub(r"\s+", ' ', titre),
                        'date': tag(xml, 'DATE_PUBLI'), 'num': tag(xml, 'NUM')})
    return out


def entree(t):
    c = classer(t['titre'], t['nature'], t['nor'])
    if not c:
        return None
    fams, conf = c
    tn = sans_accents(t['titre'])
    nature = 'Modification d’une obligation' if re.search(r"\bmodifiant\b|\bmodification\b", tn) else 'Nouvelle obligation' if t['nature'] in NORMATIF else 'Information'
    ref = re.split(r"\s+(?:relati(?:f|ve)s?|portant|modifiant|fixant|pris|pour|sur|complétant|révisant|approuvant|instituant|abrogeant)\b", t['titre'], maxsplit=1)[0][:140]
    return {'id': 'jorf:' + t['id'], 'ref': ref, 'titre': t['titre'][:400], 'date': t['date'], 'nature': nature,
            'url': f"https://www.legifrance.gouv.fr/jorf/id/{t['id']}", 'familles': fams,
            'confiance': 'haute' if conf == 'haute' else 'à vérifier', 'nor': t['nor'], 'brut': t['nature']}


# ---------- INRS : page « Les dernières publications » (pas de flux RSS sur le site). ----------
# Une publication INRS est une recommandation, jamais une obligation : nature « Recommandation ou norme ».
INRS_PAGE = 'https://www.inrs.fr/publications/les-dernieres-publications'
INRS_TYPES = {'Brochure', 'Fiche', 'Dépliant', 'Guide', 'Aide-mémoire', 'Outil'}   # vidéos, affiches, catalogues : non retenus
INRS_EXCLU = r"catalogue|formations \d{4}|^formations"
INRS_GENERAL = r"evaluation des risques|document unique|prevention des risques professionnels|maladies professionnelles|accidents? du travail|verifications periodiques|equipements? de protection individuelle"
MOTS_FAMILLES = {
    'chim': r"amiante|chimique|cancerog|cmr|poussieres?|fumees?|solvant|silice|nanomat|plomb|fiches? de donnees de securite|ventilation|aspiration|protection respiratoire",
    'ray': r"rayonnement|rayons x|radon|laser|ultraviolet|electromagnet|radioprotection|fluor 18",
    'mach': r"machines?|equipements? de travail|robot|presses?|scies?",
    'meca': r"chariots?|engins?|levage|grues?|nacelles?|ponts? roulants?|convoyeur|caces|charges en mouvement",
    'haut': r"hauteur|echafaud|echelles?|toitures?",
    'elec': r"electri|habilitation|batteries?|photovolta",
    'feu': r"incendie|explosi|atex|extincteur|evacuation",
    'bruit': r"bruit|acoustique|auditi",
    'vib': r"vibration",
    'chal': r"chaleur|canicule|froid|ambiances? thermiques?",
    'bio': r"biologique|infecti|zoonose|legionel|virus|bacteri|precautions (standard|complementaires)",
    'isol': r"travail(leurs?)? isoles?",
    'rps': r"psychosoc|stress|harcelement|violences?|epuisement|eco anxiete",
    'ee': r"entreprises? exterieures?|coactivite|plan de prevention|interimaires?",
    'conf': r"espaces? confines?|tranchees?|fouilles?",
    'manu': r"manutention|tms|musculosquelettiques|postures?|lombalgie|ergonom|port de charges?",
    'route': r"risque routier|routier en mission|conduite de vehicules?",
}


def familles_inrs(titre):
    t = sans_accents(titre)
    return sorted({F[k] for k, m in MOTS_FAMILLES.items() if re.search(m, t)})


def lire_inrs(html):
    """Fiches de la page : (section, type, référence, titre). La page ne donne pas de date de parution."""
    import html as H
    out, section = [], ''
    motif = r'<h[1-4][^>]*>(.*?)</h[1-4]>|<span class="cartouche">\s*([^<]*)</span>.*?<span class="cartouche_ref">([^<]*)</span>.*?refINRS=([^"&]*)"[^>]*>([^<]*)</a>'
    for m in re.finditer(motif, html, re.S):
        if m.group(1) is not None:
            section = re.sub(r"<[^>]+>|\s+", ' ', m.group(1)).strip()
            continue
        ref = H.unescape(m.group(3)).strip()
        if not re.match(r"^[A-Z]{1,4} ?\d", ref):
            continue
        out.append({'section': section, 'type': H.unescape(m.group(2)).strip(), 'ref': ref, 'titre': re.sub(r"\s+", ' ', H.unescape(m.group(5))).strip(),
                    'code': m.group(4)})
    return out


def entree_inrs(c, vu_le):
    t = sans_accents(c['titre'])
    if c['type'] not in INRS_TYPES or re.search(INRS_EXCLU, t):
        return None
    fams = familles_inrs(c['titre'])
    maj = c['section'].lower().startswith('mise')
    return {'id': 'inrs:' + c['ref'] + (':maj' if maj else ''), 'ref': f"INRS {c['ref']}", 'titre': c['titre'][:400], 'date': vu_le,
            'nature': 'Recommandation ou norme', 'url': 'https://www.inrs.fr/media.html?refINRS=' + re.sub(r"[^A-Za-z0-9%\-]", '', c['code']),
            'familles': fams, 'confiance': 'haute' if fams or re.search(INRS_GENERAL, t) else 'à vérifier',
            'resume': f"{c['type']} INRS ({'mise à jour' if maj else 'nouveauté'}), repérée le {vu_le[8:10]}/{vu_le[5:7]}/{vu_le[:4]}. Recommandation, pas une obligation : voir si elle change vos mesures de prévention.",
            'source': 'INRS', 'section': c['section'], 'type': c['type'], 'code': c['code']}


def collecter_inrs(ancien, items):
    """Nouvelles fiches de la page INRS. Au tout premier passage, seules les « Nouveautés » sont proposées :
    le reste de la page sert de point de départ, sinon chaque dossier recevrait d'un coup une soixantaine de tâches."""
    vus = set(ancien.get('inrs_vus', []))
    premier = not vus
    cartes = lire_inrs(http(INRS_PAGE).decode('utf-8', 'replace'))
    if not cartes:
        raise ValueError('page INRS lue mais aucune publication reconnue : la mise en page a peut-être changé')
    jour = datetime.date.today().isoformat()
    n = 0
    for c in cartes:
        cle = c['ref'] + ('|maj' if c['section'].lower().startswith('mise') else '')
        if cle in vus:
            continue
        vus.add(cle)
        if premier and not c['section'].lower().startswith('nouveaut'):
            continue
        e = entree_inrs(c, jour)
        if e and e['id'] not in items:
            items[e['id']] = e; n += 1
    return sorted(vus), n, len(cartes)


def http(url):
    req = urllib.request.Request(url, headers={'User-Agent': UA})
    for essai in range(4):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except Exception as e:
            if essai == 3:
                raise
            time.sleep(5 * (essai + 1))


def main():
    ancien = json.loads(SORTIE.read_text(encoding='utf-8')) if SORTIE.exists() else {'items': [], 'archives': []}
    vus = set(ancien.get('archives', []))
    try:
        index = http(BASE).decode('utf-8', 'replace')
    except Exception as e:   # une source indisponible n'empêche pas l'autre
        print('Journal officiel illisible ce jour :', e); index = ''
    archives = sorted(set(re.findall(r'href="(JORF_(\d{8})-\d{6}\.tar\.gz)"', index)))
    limite = (datetime.date.today() - datetime.timedelta(days=JOURS_RATTRAPAGE)).strftime('%Y%m%d')
    a_lire = [f for f, d in archives if d >= limite and f not in vus]
    # Les textes déjà retenus sont reclassés à chaque passage : une règle corrigée s'applique aussi au passé.
    items = {}
    for x in ancien.get('items', []):
        if x['id'].startswith('inrs:'):
            e = entree_inrs({'section': x.get('section', ''), 'type': x.get('type', ''), 'ref': x['ref'].replace('INRS ', ''), 'titre': x['titre'], 'code': x.get('code', '')}, x['date'])
            if e:
                items[e['id']] = e
            continue
        brut = x.get('brut') or sans_accents(x.get('titre', '')).split(' ')[0].upper()
        e = entree({'id': x['id'].replace('jorf:', ''), 'nature': brut, 'nor': x.get('nor', ''), 'titre': x.get('titre', ''), 'date': x.get('date', '')})
        if e:
            items[e['id']] = e
    lus = 0
    for f in a_lire:
        try:
            textes = lire_archive(http(BASE + f))
        except Exception as e:
            print('Archive illisible, reprise au prochain passage :', f, e)
            continue
        for t in textes:
            e = entree(t)
            if e:
                items[e['id']] = e
        vus.add(f); lus += 1
    inrs_vus, n_inrs, etat_inrs = ancien.get('inrs_vus', []), 0, ''
    try:
        inrs_vus, n_inrs, nb = collecter_inrs(ancien, items)
        etat_inrs = f'{nb} publication(s) lue(s) sur la page INRS, {n_inrs} nouvelle(s)'
    except Exception as e:
        etat_inrs = 'INRS illisible ce jour : ' + str(e)[:150]
    print(etat_inrs)
    seuil = (datetime.date.today() - datetime.timedelta(days=GARDER_JOURS)).isoformat()
    garde = sorted((x for x in items.values() if (x.get('date') or '9999') >= seuil), key=lambda x: x.get('date', ''), reverse=True)
    sortie = {'maj': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%MZ'),
              'source': 'Journal officiel (données ouvertes de la DILA) et dernières publications de l’INRS', 'depuis': seuil,
              'inrs_vus': inrs_vus, 'etat_inrs': etat_inrs,
              'archives': sorted(v for v in vus if v[5:13] >= limite)[-120:], 'items': garde}
    SORTIE.write_text(json.dumps(sortie, ensure_ascii=False, indent=1), encoding='utf-8')
    print(f'{lus} archive(s) lue(s), {len(garde)} texte(s) retenu(s), dont {sum(x["confiance"] == "haute" for x in garde)} en confiance haute.')


if __name__ == '__main__':
    main()
