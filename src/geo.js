// Where the invented company is and where it sends its goods. One set per kind of
// company: the default is northern Europe, as it always was, and a profile may name
// another one in its `geo`. Everything here is a list of places; nothing is looked up.

const words = (s) => s.trim().split(/\s+/);

// The sites of the company, each a code and the town it stands in. The code is what a
// host name carries (api-gdn-03), so it stays short and lower-case.
export const EUROPE = {
  sites: [['gdn', 'Gdansk'], ['mma', 'Malmo'], ['ham', 'Hamburg'], ['rtm', 'Rotterdam'], ['rix', 'Riga'], ['tku', 'Turku'], ['aar', 'Aarhus'], ['anr', 'Antwerp'], ['bio', 'Bilbao'], ['trs', 'Trieste'], ['got', 'Gothenburg'], ['hel', 'Helsinki'], ['tll', 'Tallinn'], ['klj', 'Klaipeda'], ['szz', 'Szczecin'], ['kel', 'Kiel'], ['osl', 'Oslo'], ['bgo', 'Bergen'], ['leh', 'Le Havre'], ['gvn', 'Genoa'], ['kop', 'Koper'], ['cnd', 'Constanta'], ['prg', 'Prague'], ['waw', 'Warsaw']],
  // The towns a record may name, and the first of them are the cities a page shows.
  cities: ['Gdansk', 'Malmo', 'Hamburg', 'Rotterdam', 'Riga', 'Turku', 'Aarhus', 'Antwerp', 'Bilbao', 'Trieste'],
  towns: words('Gdansk Malmo Hamburg Rotterdam Riga Turku Aarhus Antwerp Bilbao Trieste Gothenburg Helsinki Tallinn Klaipeda Szczecin Kiel Oslo Bergen Genoa Koper Constanta Prague Warsaw Bremen Lubeck Rostock Stavanger Esbjerg Ghent Porto Nantes Marseille Valencia Rijeka Varna Vilnius Poznan Brno Linz Basel'),
  // The countries a bank account may belong to: code, currency, and the towns of it.
  lands: [['PL', 'PLN', ['Gdansk', 'Szczecin', 'Poznan', 'Warsaw']], ['SE', 'SEK', ['Malmo', 'Gothenburg']], ['DE', 'EUR', ['Hamburg', 'Bremen', 'Kiel', 'Rostock']], ['NL', 'EUR', ['Rotterdam']], ['FI', 'EUR', ['Helsinki', 'Turku']]],
  // Every town to its country, for whoever is paid.
  homeByLand: { PL: 'Gdansk Szczecin Warsaw Poznan', SE: 'Malmo Gothenburg', DE: 'Hamburg Kiel Bremen Lubeck Rostock', NL: 'Rotterdam', LV: 'Riga', FI: 'Turku Helsinki', DK: 'Aarhus Esbjerg', BE: 'Antwerp Ghent', ES: 'Bilbao Valencia', IT: 'Trieste Genoa', EE: 'Tallinn', LT: 'Klaipeda Vilnius', NO: 'Oslo Bergen Stavanger', SI: 'Koper', RO: 'Constanta', CZ: 'Prague Brno', PT: 'Porto', FR: 'Nantes Marseille', HR: 'Rijeka', BG: 'Varna', AT: 'Linz', CH: 'Basel' },
  // The six sites the company itself stands at, in the company of real size.
  home: [['gdn', 'Gdansk'], ['ham', 'Hamburg'], ['rtm', 'Rotterdam'], ['got', 'Gothenburg'], ['rix', 'Riga'], ['osl', 'Oslo']],
};

// A forwarding company in the United States that ships to Turkey and the Middle East.
// Its own offices are American, the offices it ships through are not, and an account
// is in dollars or in the currency of the country it is in.
export const GULF = {
  sites: [['chi', 'Chicago'], ['hou', 'Houston'], ['nwr', 'Newark'], ['sav', 'Savannah'], ['lax', 'Los Angeles'], ['dal', 'Dallas'], ['ist', 'Istanbul'], ['izm', 'Izmir'], ['mer', 'Mersin'], ['dxb', 'Dubai'], ['jed', 'Jeddah'], ['dmm', 'Dammam'], ['doh', 'Doha'], ['kwt', 'Kuwait'], ['mct', 'Muscat'], ['amm', 'Amman'], ['bey', 'Beirut'], ['bas', 'Basra']],
  cities: ['Chicago', 'Houston', 'Newark', 'Savannah', 'Los Angeles', 'Dallas', 'Istanbul', 'Izmir', 'Mersin', 'Dubai'],
  towns: words('Chicago Houston Newark Savannah Los Angeles Dallas Atlanta Miami Norfolk Charleston Baltimore Oakland Seattle Denver Istanbul Izmir Mersin Bursa Antalya Trabzon Samsun Adana Gaziantep Konya Dubai Jeddah Dammam Riyadh Doha Kuwait Muscat Manama Amman Beirut Basra Erbil Alexandria Cairo'),
  lands: [['US', 'USD', ['Chicago', 'Houston', 'Newark', 'Savannah', 'Los Angeles', 'Dallas']], ['TR', 'TRY', ['Istanbul', 'Izmir', 'Mersin', 'Bursa']], ['AE', 'AED', ['Dubai']], ['SA', 'SAR', ['Jeddah', 'Dammam', 'Riyadh']], ['QA', 'QAR', ['Doha']], ['KW', 'KWD', ['Kuwait']], ['OM', 'OMR', ['Muscat']]],
  homeByLand: { US: 'Chicago Houston Newark Savannah Dallas Los Angeles Atlanta Miami Norfolk Charleston Baltimore Oakland Seattle Denver', TR: 'Istanbul Izmir Mersin Bursa Antalya Trabzon Samsun Adana Gaziantep Konya', AE: 'Dubai', SA: 'Jeddah Dammam Riyadh', QA: 'Doha', KW: 'Kuwait', OM: 'Muscat', BH: 'Manama', JO: 'Amman', LB: 'Beirut', IQ: 'Basra Erbil', EG: 'Alexandria Cairo' },
  home: [['chi', 'Chicago'], ['hou', 'Houston'], ['nwr', 'Newark'], ['sav', 'Savannah'], ['lax', 'Los Angeles'], ['dal', 'Dallas']],
  // What leaves the United States, and where it goes: a shipment runs one way only.
  origin: ['Chicago', 'Houston', 'Newark', 'Savannah', 'Los Angeles', 'Dallas'],
  destination: ['Istanbul', 'Izmir', 'Mersin', 'Bursa', 'Antalya', 'Dubai', 'Jeddah', 'Dammam', 'Riyadh', 'Doha', 'Kuwait', 'Muscat', 'Amman', 'Beirut', 'Basra'],
};

export const GEO = { EUROPE, GULF };
