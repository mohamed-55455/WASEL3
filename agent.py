"""مساعد التصنيف: يقترح فقط، ولا يقرر.

بيصنف الشكوى لـ3 مستويات (شديدة / متوسطة / ضعيفة) مع سبب مكتوب،
وبيلخص إنذارات الأعطال المتكررة على الماكينات.
النسخة دي قواعد ثابتة (مش ذكاء اصطناعي) عشان تشتغل من غير مفاتيح أو تكلفة.
ممكن لاحقا تستبدل suggest() بنداء لنموذج AI بنفس المدخلات والمخرجات.
"""
import re

LEVELS = ("شديدة", "متوسطة", "ضعيفة")

# نوع الشكوى -> (المستوى، القسم، سبب التصنيف)
KIND_RULES = {
    "unknown_transaction": ("شديدة", "مكافحة الاحتيال", "عملية لا يعرفها العميل"),
    "cash_not_received": ("متوسطة", "عمليات البطاقات", "سحب من ماكينة ولم تُصرف النقدية"),
    "wrong_transfer": ("متوسطة", "التحويلات", "مشكلة في تحويل"),
    "other": ("ضعيفة", "خدمة العملاء", "شكوى عامة"),
}
FRAUD_WORDS = ["سرق", "مسروق", "احتيال", "نصب", "مش أنا", "مش انا", "لم أقم"]


def mask(text: str) -> str:
    """يخفي أي رقم طويل (بطاقة، حساب، رقم قومي) قبل التخزين."""
    return re.sub(r"\d(?:[ -]?\d){7,}", "[رقم مخفي]", text)


def suggest(kind: str, details: str) -> dict:
    level, department, why = KIND_RULES.get(kind, KIND_RULES["other"])
    hit = next((w for w in FRAUD_WORDS if w in details), None)
    if hit and level != "شديدة":
        level, department, why = "شديدة", "مكافحة الاحتيال", f"النص فيه عبارة «{hit}»"
    return {"level": level, "department": department, "reason": why}


def department_for(kind: str, level: str) -> str:
    """القسم المناسب لما الموظف ينقل الشكوى لمستوى تاني."""
    if level == "شديدة":
        return "مكافحة الاحتيال"
    if level == "ضعيفة":
        return "خدمة العملاء"
    rule = KIND_RULES.get(kind)
    return rule[1] if rule and rule[0] == "متوسطة" else "العمليات المصرفية"


def summarize_alert(atm: str, times: list, now: float) -> str:
    """ملخص إنذار الماكينة لخدمة العملاء."""
    minutes = max(1, int((now - min(times)) / 60))
    return (f"{len(times)} شكاوى «لم أستلم النقدية» على {atm} خلال آخر {minutes} دقيقة. "
            "النمط ده بيشير لعطل محتمل في الماكينة، ويُنصح بتحويلها للصيانة.")
