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
    index = http(BASE).decode('utf-8', 'replace')
    archives = sorted(set(re.findall(r'href="(JORF_(\d{8})-\d{6}\.tar\.gz)"', index)))
    limite = (datetime.date.today() - datetime.timedelta(days=JOURS_RATTRAPAGE)).strftime('%Y%m%d')
    a_lire = [f for f, d in archives if d >= limite and f not in vus]
    # Les textes déjà retenus sont reclassés à chaque passage : une règle corrigée s'applique aussi au passé.
    items = {}
    for x in ancien.get('items', []):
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
    seuil = (datetime.date.today() - datetime.timedelta(days=GARDER_JOURS)).isoformat()
    garde = sorted((x for x in items.values() if (x.get('date') or '9999') >= seuil), key=lambda x: x.get('date', ''), reverse=True)
    sortie = {'maj': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%MZ'),
              'source': 'Journal officiel, données ouvertes de la DILA (licence ouverte)', 'depuis': seuil,
              'archives': sorted(v for v in vus if v[5:13] >= limite)[-120:], 'items': garde}
    SORTIE.write_text(json.dumps(sortie, ensure_ascii=False, indent=1), encoding='utf-8')
    print(f'{lus} archive(s) lue(s), {len(garde)} texte(s) retenu(s), dont {sum(x["confiance"] == "haute" for x in garde)} en confiance haute.')


if __name__ == '__main__':
    main()
