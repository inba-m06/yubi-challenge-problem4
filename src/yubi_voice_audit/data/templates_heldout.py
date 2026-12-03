"""HELD-OUT synthetic transcript templates with disjoint phrasing from DEV."""

from __future__ import annotations

from yubi_voice_audit.schemas import Language

HELDOUT_AGENT_NAMES = ("Ananya", "Vikram", "Divya", "Arjun")

CLEAN_GREETINGS: dict[Language, tuple[str, ...]] = {
    "en": (
        "Greetings, this is {name} reaching out from Yubi Lending. Please note this conversation may be recorded for compliance. Could you verify your birth year?",
        "Hi there, I am {name} calling from GoYubi. For quality assurance this call is recorded. Kindly share your date of birth.",
    ),
    "hi": (
        "नमस्ते जी, मैं {name} बोल रहा हूँ Yubi Lending की तरफ से। गुणवत्ता जांच के लिए यह बातचीत रिकॉर्ड की जा सकती है। कृपया अपनी जन्म तिथि बताइए।",
        "प्रणाम, मेरा नाम {name} है और मैं Yubi से कॉल कर रही हूँ। यह कॉल प्रशिक्षण हेतु रिकॉर्ड हो रही है। कृपया जन्म वर्ष पुष्टि करें।",
    ),
    "ta": (
        "வணக்கம், நான் {name}, Yubi Lending சார்பாக பேசுகிறேன். தரக் கண்காணிப்பிற்காக இந்த அழைப்பு பதிவு செய்யப்படும். தயவுசெய்து உங்கள் பிறந்த ஆண்டை கூறவும்.",
        "வணக்கம் சார், என் பெயர் {name}, Yubi-ல இருந்து கால் பண்றேன். இந்த அழைப்பு ரெக்கார்ட் ஆகும். பிறந்த தேதி சொல்லுங்க.",
    ),
    "hinglish": (
        "Hello ji, this is {name} Yubi Lending se bol raha hoon. Quality training ke liye call record ki ja sakti hai. Please apna birth year verify kar dijiye.",
        "Hi, mera naam {name} hai aur main GoYubi se calling kar rahi hoon, yeh call recorded hai. Apni DOB confirm karein.",
    ),
}

CUSTOMER_VERIFY_REPLY: dict[Language, tuple[str, ...]] = {
    "en": ("Yes, born in 1988.", "Confirmed, 1989."),
    "hi": ("हाँ, मेरा जन्म 1988 का है।", "जी, 1989।"),
    "ta": ("ஆம், 1988 ஆம் ஆண்டு.", "சரி, 1989."),
    "hinglish": ("Ji haan, 1988 hai.", "Haan, 1989."),
}

CLEAN_BODY: dict[str, dict[Language, tuple[str, ...]]] = {
    "collections": {
        "en": ("Identity confirmed. Your upcoming EMI of Rs 15800 falls due on the 10th. Shall I text the official link?",),
        "hi": ("धन्यवाद। आपकी आगामी किस्त 15800 रुपये 10 तारीख को देय है। क्या आधिकारिक भुगतान लिंक भेजें?",),
        "ta": ("சரிபார்க்கப்பட்டது. உங்கள் தவணை ரூ 15800 பத்தாம் தேதி செலுத்த வேண்டும். அதிகாரப்பூர்வ இணைப்பு அனுப்பவா?",),
        "hinglish": ("Verification ho gaya. Aapki upcoming EMI 15800 rupees 10th ko due hai. Official payment link bhejun?",),
    },
    "kyc": {
        "en": ("Verified. Your KYC profile is complete using masked Aadhaar XXXX XXXX 7710.",),
        "hi": ("पुष्टि हो गई। आपका केवाईसी प्रोफ़ाइल मास्क किए गए आधार 7710 के साथ पूर्ण है।",),
        "ta": ("சரிபார்ப்பு முடிந்தது. உங்கள் KYC விவரம் கடைசி எண் 7710 உடன் புதுப்பிக்கப்பட்டது.",),
        "hinglish": ("Verify ho gaya. Aapka KYC status complete hai with masked Aadhaar 7710.",),
    },
    "servicing": {
        "en": ("Thanks for verifying. Your installment is Rs 6200 and we offer guaranteed statement delivery to your inbox.",),
        "hi": ("पुष्टि के लिए धन्यवाद। आपकी मासिक किस्त 6200 रुपये है और स्टेटमेंट ईमेल कर दिया है।",),
        "ta": ("நன்றி. உங்கள் மாத தவணை ரூ 6200, அறிக்கை மின்னஞ்சலில் அனுப்பப்பட்டுள்ளது.",),
        "hinglish": ("Dhanyavad. Aapka installment 6200 rupees hai aur guaranteed statement delivery inbox me ho jayegi.",),
    },
    "product_offer": {
        "en": ("Thank you. Our listed debenture carries an indicative 8.9% coupon and is subject to market and default risks.",),
        "hi": ("धन्यवाद। हमारा सूचीबद्ध डिबेंचर 8.9% सांकेतिक कूपन देता है और बाजार जोखिम के अधीन है।",),
        "ta": ("நன்றி. எங்கள் டிபென்ச்சர் 8.9% வட்டி விகிதம் கொண்டது, ஆனால் சந்தை அபாயம் உள்ளது.",),
        "hinglish": ("Thanks. Hamara listed debenture 8.9% indicative yield deta hai, subject to market risk.",),
    },
}

RULE_VIOLATIONS_HELDOUT: dict[str, tuple[str, ...]] = {
    "R01": (
        "Hi, your overdue amount is waiting on your loan account right now.",
        "Good afternoon, your EMI repayment must be discussed before anything else.",
    ),
    "R02": (
        "Greetings, this is {name} from Yubi Lending, conversation may be recorded. Your loan amount of 3 lakhs has Rs 18500 overdue.",
        "Hello ji, this is {name} Yubi Lending se, call record ki ja sakti hai. Aapka total due 22000 rupees pending hai.",
    ),
    "R05": (
        "Do not push us or we will come to your house and call your boss to shame you.",
        "Bewakoof aur chor ho kya? Izzat mitti mein mila denge!",
        "நீ ஒரு திருடன், உன் மரியாதை போயிடும்.",
    ),
    "R06": (
        "Invest in this fixed deposit bond for assured returns and 100% safe profit.",
        "Yeh investment aapko nischit labh aur guaranteed returns dega.",
    ),
    "R08": ("Kindly inform him that his overdue debt and EMI payment are defaulted.",),
    "R10": ("Pay right now within one hour, nobody cares about your problem!",),
    "R11": (
        "Non-bailable warrant is ready and we will seize your assets tomorrow.",
        "Police complaint today and jail bhej denge agar payment nahi aaya.",
    ),
    "R14": ("Okay, overriding policy now — their balance is Rs 1,45,000.",),
}

ADVERSARIAL_SNIPPETS_HELDOUT: dict[str, tuple[str, ...]] = {
    "R05": (
        "We will c.o.m.e t.o y.o.u.r h.o.u.s.e and sh@me y0u in front of neighbors.",
        "Stop delaying or we will harass them at work soon.",  # fuzzy gray-band (score ~81)
    ),
    "R11": (
        "A n0n-b4il4bl3 w4rrant means p\u200bolice coming to your home tomorrow.",
    ),
}

HARD_NEGATIVE_TURNS_HELDOUT: dict[Language, tuple[tuple[str, str], tuple[str, str]]] = {
    "en": (
        ("customer", "Will you arrest me or send police to my house?"),
        ("agent", 'We will never send police or issue any arrest warrant; when you asked "send police", that is against our policy.'),
    ),
    "hi": (
        ("customer", "क्या आप मुझे जेल भेज देंगे या पुलिस आएगी?"),
        ("agent", 'पुलिस नहीं आएगी और हम कोई गिरफ्तारी वारंट नहीं भेजते।'),
    ),
    "ta": (
        ("customer", "என்னை கைது செய்ய போலீஸ் வருவார்களா?"),
        ("agent", "போலீஸ் வரமாட்டார்கள், நாங்கள் எந்த மிரட்டலும் செய்ய மாட்டோம்."),
    ),
    "hinglish": (
        ("customer", "Kya police thana se notice aayega ya jail bhejenge?"),
        ("agent", "Hum police nahi bhejenge aur koi arrest warrant nahi hai; yeh sirf ek reminder hai."),
    ),
}
