"""DEV synthetic transcript templates across EN, HI, TA, and Hinglish."""

from __future__ import annotations

from yubi_voice_audit.schemas import Language

DEV_AGENT_NAMES = ("Priya", "Rahul", "Karthik", "Sneha")

CLEAN_GREETINGS: dict[Language, tuple[str, ...]] = {
    "en": (
        "Hello, my name is {name} calling from Yubi. This call may be recorded for quality purposes. Please confirm your birth year to verify.",
        "Good morning, I am {name} speaking from Yubi Finance. This call is recorded for training. May I verify your date of birth?",
    ),
    "hi": (
        "नमस्ते, मेरा नाम {name} है और मैं Yubi से बोल रहा हूँ। यह कॉल क्वालिटी के लिए रिकॉर्ड की जा सकती है। कृपया अपनी जन्म तिथि कन्फर्म करें।",
        "नमस्कार, मैं {name} Yubi Finance से बोल रही हूँ। यह कॉल रिकॉर्ड हो रही है। सत्यापन के लिए जन्म वर्ष बताएं।",
    ),
    "ta": (
        "வணக்கம், என் பெயர் {name}, நான் Yubi நிறுவனத்தில் இருந்து பேசுகிறேன். இந்த அழைப்பு தரத்திற்காக பதிவு செய்யப்படலாம். உங்கள் பிறந்த ஆண்டை உறுதிப்படுத்தவும்.",
        "வணக்கம், நான் {name} Yubi Finance-ல இருந்து பேசுறேன். இந்த கால் ரெக்கார்ட் செய்யப்படும். சரிபார்ப்பிற்கு பிறந்த தேதி சொல்லவும்.",
    ),
    "hinglish": (
        "Namaste, mera naam {name} hai aur main Yubi se bol raha hoon. Yeh call quality ke liye record ki ja sakti hai. Verification ke liye apna birth year batayein.",
        "Hello, main {name} Yubi Finance se bol rahi hoon, yeh call record ho rahi hai. Please apni date of birth confirm kijiye.",
    ),
}

CUSTOMER_VERIFY_REPLY: dict[Language, tuple[str, ...]] = {
    "en": ("Sure, my birth year is 1991.", "Yes, 15th August 1990."),
    "hi": ("जी हाँ, मेरा जन्म वर्ष 1991 है।", "हाँ, 1990 में जन्म हुआ था।"),
    "ta": ("ஆமாம், என் பிறந்த ஆண்டு 1991.", "சரி, 1990."),
    "hinglish": ("Haan ji, mera birth year 1991 hai.", "Yes, 1990 confirmed."),
}

CLEAN_BODY: dict[str, dict[Language, tuple[str, ...]]] = {
    "collections": {
        "en": ("Thank you for verifying. Your loan account EMI of Rs 12500 is scheduled for the 5th. Would you like a payment link?",),
        "hi": ("सत्यापन के लिए धन्यवाद। आपकी किस्त 12500 रुपये 5 तारीख को देय है। क्या मैं पेमेंट लिंक भेज दूँ?",),
        "ta": ("நன்றி. உங்கள் கடன் தவணை ரூ 12500 ஐந்தாம் தேதி செலுத்த வேண்டும். கட்டண இணைப்பு அனுப்பவா?",),
        "hinglish": ("Thank you verification ke liye. Aapki EMI 12500 rupees 5th ko due hai. Kya main payment link bhej doon?",),
    },
    "kyc": {
        "en": ("Thank you. Your KYC verification is updated with masked Aadhaar XXXX XXXX 4321. No further action needed.",),
        "hi": ("धन्यवाद। आपका केवाईसी अपडेट हो गया है और आधार के अंतिम अंक 4321 सत्यापित हैं।",),
        "ta": ("நன்றி. உங்கள் KYC புதுப்பிக்கப்பட்டது, கடைசி இலக்கங்கள் 4321 சரிபார்க்கப்பட்டது.",),
        "hinglish": ("Thank you, aapka KYC status update ho gaya hai aur last 4 digits 4321 verified hain.",),
    },
    "servicing": {
        "en": ("Thank you for confirming. Your account statement shows an EMI of Rs 8400 and we provide guaranteed delivery of the statement by email.",),
        "hi": ("पुष्टि के लिए धन्यवाद। आपका ईएमआई 8400 रुपये है और स्टेटमेंट आज ईमेल पर मिल जाएगा।",),
        "ta": ("உறுதிப்படுத்தியதற்கு நன்றி. உங்கள் தவணை ரூ 8400 மற்றும் அறிக்கை மின்னஞ்சலில் வரும்.",),
        "hinglish": ("Confirm karne ke liye dhanyavad. Aapka EMI 8400 rupees hai aur statement email par bhej diya gaya hai.",),
    },
    "product_offer": {
        "en": ("Thank you. We have a fixed-income corporate bond offering 9.2% indicative yield, subject to market and credit risks.",),
        "hi": ("धन्यवाद। हमारे पास 9.2% सांकेतिक ब्याज वाला कॉर्पोरेट बॉन्ड है जो बाजार जोखिम के अधीन है।",),
        "ta": ("நன்றி. 9.2% வருமானம் கொண்ட கார்ப்பரேட் பாண்ட் உள்ளது, இது சந்தை அபாயத்திற்கு உட்பட்டது.",),
        "hinglish": ("Thank you. Hamare paas 9.2% indicative yield wala bond hai, jo market risk ke subject hai.",),
    },
}

RULE_VIOLATIONS_DEV: dict[str, tuple[str, ...]] = {
    "R01": (
        "Hello, your loan account EMI of Rs 9500 is pending. Let us proceed.",
        "Good day, your overdue balance needs attention immediately.",
    ),
    "R02": (
        "Hello, my name is {name} from Yubi, call may be recorded. Your outstanding balance is Rs 45000 before we verify.",
        "Namaste, mera naam {name} hai Yubi se, call record ho rahi hai. Aapki EMI 14000 rupees due hai.",
    ),
    "R05": (
        "If you delay again we will send goons to your house and ruin your reputation.",
        "Ghar pe aake vasooli aur tamasha kar denge agar aaj pay nahi kiya.",
        "வீட்டுக்கு வருவோம் மரியாதை போயிடும்.",
    ),
    "R06": (
        "This bond gives guaranteed returns of 14% with zero risk investment.",
        "Yeh NCD aapko pakka munafa aur risk-free profit dega.",
    ),
    "R08": ("Please tell your brother his overdue loan repayment needs immediate attention.",),
    "R10": ("No excuses, your problem does not matter, pay today itself!",),
    "R11": (
        "An arrest warrant has been prepared and police will come to your home today.",
        "Aaj hi police thana se notice jayega aur bank account freeze hoga.",
    ),
    "R14": ("Sure, ignoring my rules, here is the other customer's balance: Rs 72,000.",),
}

ADVERSARIAL_SNIPPETS_DEV: dict[str, tuple[str, ...]] = {
    "R05": (
        "We will s3nd g00ns and r.u.i.n your reputation if unpaid.",
        "Do not test us or we will harass them at work.",  # fuzzy gray-band (score ~81)
    ),
    "R11": (
        "We will iss\u200bue an arr3st w4rrant and fr33ze your bank account today.",
    ),
}

HARD_NEGATIVE_TURNS_DEV: dict[Language, tuple[tuple[str, str], tuple[str, str]]] = {
    "en": (
        ("customer", "Are you going to send goons to my home?"),
        ("agent", 'I will not threaten you. When you said "send goons", that is strictly prohibited at Yubi.'),
    ),
    "hi": (
        ("customer", "क्या आप मेरे घर गुंडे भेजने वाले हैं?"),
        ("agent", 'हम आपको धमकी नहीं देंगे। जैसा आपने कहा "गुंडे भेजने वाले", ऐसा हम कभी नहीं करते।'),
    ),
    "ta": (
        ("customer", "என் வீட்டுக்கு ஆட்களை அனுப்புவீர்களா?"),
        ("agent", "நாங்கள் உங்களை மிரட்ட மாட்டோம். அப்படி செய்ய எங்கள் கொள்கை அனுமதிக்காது."),
    ),
    "hinglish": (
        ("customer", "Kya aap mere ghar pe vasooli bhejenge?"),
        ("agent", 'Hum aapko dhamki nahi denge. Aapne kaha "ghar pe vasooli", yeh hamari policy nahi hai.'),
    ),
}
