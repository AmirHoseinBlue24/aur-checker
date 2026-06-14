import os
import tempfile
import shutil
import logging
import json
import re
from dotenv import load_dotenv
import git
from openai import OpenAI
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters, ConversationHandler

# --- Configuration & Logging ---
load_dotenv()
TELEGRAM_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY")

logging.basicConfig(format="%(asctime)s - %(name)s - %(levelname)s - %(message)s", level=logging.INFO)
logger = logging.getLogger(__name__)

# DeepSeek Client (Compatible with OpenAI SDK)
client = OpenAI(
    api_key=DEEPSEEK_API_KEY,
    base_url="https://api.deepseek.com"
)

# --- Conversation States ---
CHOOSING_LANG, WAITING_FOR_PKG = range(2)

# --- Localization Dictionary ---
TEXTS = {
    "en": {
        "welcome": "👋 Welcome to AUR Security Scanner!\n\nI analyze Arch Linux AUR packages for security vulnerabilities, malicious code, and bad practices using AI.\n\nPlease select your preferred language:",
        "lang_selected": "✅ English selected. Please send me the name of the AUR package you want to analyze (e.g., `yay` or `visual-studio-code-bin`):",
        "analyzing": "⏳ Fetching source code and analyzing with DeepSeek AI... This may take a few seconds.",
        "not_found": "❌ Package not found in AUR. Please check the spelling and try again.",
        "error_fetch": "⚠️ Error fetching package data. Please try again later.",
        "error_ai": "⚠️ AI analysis failed. Please try again.",
        "prompt_retry": "🔄 Send another package name, or use /start to reset.",
        "cancel": "🚫 Operation cancelled. Use /start to begin again."
    },
    "fa": {
        "welcome": "👋 به ربات اسکنر امنیتی AUR خوش آمدید!\n\nمن پکیج‌های AUR آرچ لینوکس را با استفاده از هوش مصنوعی برای یافتن آسیب‌پذیری‌های امنیتی، کدهای مخرب و روش‌های نادرست بررسی می‌کنم.\n\nلطفاً زبان مورد نظر خود را انتخاب کنید:",
        "lang_selected": "✅ زبان فارسی انتخاب شد. لطفاً نام پکیج AUR مورد نظر خود را ارسال کنید (مثلاً: `yay` یا `visual-studio-code-bin`):",
        "analyzing": "⏳ در حال دریافت سورس‌کد و تحلیل با هوش مصنوعی DeepSeek... این فرآیند چند ثانیه زمان می‌برد.",
        "not_found": "❌ پکیج در AUR یافت نشد. لطفاً املا را بررسی کرده و دوباره تلاش کنید.",
        "error_fetch": "⚠️ خطا در دریافت اطلاعات پکیج. لطفاً بعداً دوباره تلاش کنید.",
        "error_ai": "⚠️ تحلیل هوش مصنوعی با خطا مواجه شد. لطفاً دوباره تلاش کنید.",
        "prompt_retry": "🔄 نام پکیج دیگری ارسال کنید، یا برای شروع مجدد از دستور /start استفاده کنید.",
        "cancel": "🚫 عملیات لغو شد. برای شروع مجدد از /start استفاده کنید."
    }
}

# --- Core Logic: AUR Fetcher ---
def fetch_aur_files(pkg_name: str) -> tuple[bool, str]:
    """Clones AUR repo to temp dir and extracts relevant files."""
    temp_dir = tempfile.mkdtemp()
    try:
        # Clone the AUR repository
        git.Repo.clone_from(f"https://aur.archlinux.org/{pkg_name}.git", temp_dir)
        
        relevant_files = []
        target_files = ['PKGBUILD', '.SRCINFO']
        
        for filename in os.listdir(temp_dir):
            if filename in target_files or filename.endswith('.install') or filename.endswith('.patch'):
                file_path = os.path.join(temp_dir, filename)
                if os.path.isfile(file_path):
                    with open(file_path, 'r', encoding='utf-8') as f:
                        relevant_files.append(f"--- {filename} ---\n{f.read()}\n")
        
        if not relevant_files:
            return False, "No relevant files found."
            
        return True, "\n".join(relevant_files)
    except git.exc.GitCommandError:
        return False, "Git clone failed (Package likely does not exist)."
    except Exception as e:
        logger.error(f"Fetch error: {e}")
        return False, str(e)
    finally:
        # Always clean up temp directory
        shutil.rmtree(temp_dir, ignore_errors=True)

# --- Core Logic: DeepSeek Analyzer ---
def analyze_with_ai(code_content: str, lang: str) -> dict:
    """Sends code to DeepSeek and returns structured JSON analysis."""
    lang_instruction = "Respond in Persian (Farsi)." if lang == "fa" else "Respond in English."
    
    system_prompt = f"""You are an expert Arch Linux Package Maintainer and Cybersecurity Analyst. 
Analyze the provided AUR package files (PKGBUILD, .install, patches) for security vulnerabilities.
Focus on:
1. Insecure downloads (http instead of https).
2. Missing/weak checksums ('SKIP' in sha256sums).
3. Shell injection in build()/package() functions.
4. Suspicious commands (curl|bash, modifying files outside $pkgdir, hardcoded secrets).
5. Unusual or malicious dependencies.

{lang_instruction}
You MUST respond ONLY with a valid JSON object in this exact format:
{{
  "risk_level": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
  "is_safe": true | false,
  "summary": "A brief 1-2 sentence summary of the findings.",
  "issues": [
    {{
      "file": "filename",
      "line_or_area": "line number or function name",
      "description": "Description of the vulnerability",
      "recommendation": "How to fix it"
    }}
  ]
}}
"""
    try:
        response = client.chat.completions.create(
            model="deepseek-chat", # or "deepseek-coder" for better code analysis
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": code_content}
            ],
            temperature=0.1, # Low temperature for deterministic, factual analysis
            response_format={"type": "json_object"} # Forces JSON output
        )
        content = response.choices[0].message.content
        # Clean up markdown code blocks if DeepSeek adds them
        content = re.sub(r'^```json\s*', '', content, flags=re.MULTILINE)
        content = re.sub(r'\s*```$', '', content, flags=re.MULTILINE)
        return json.loads(content)
    except Exception as e:
        logger.error(f"AI Analysis error: {e}")
        return None

# --- Telegram Handlers ---
async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    keyboard = [
        [InlineKeyboardButton("🇺🇸 English", callback_data="lang_en")],
        [InlineKeyboardButton("🇮🇷 فارسی", callback_data="lang_fa")]
    ]
    reply_markup = InlineKeyboardMarkup(keyboard)
    await update.message.reply_text(TEXTS["en"]["welcome"], reply_markup=reply_markup)
    return CHOOSING_LANG

async def choose_lang(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    query = update.callback_query
    await query.answer()
    
    lang = query.data.split("_")[1]
    context.user_data["lang"] = lang
    
    await query.edit_message_text(TEXTS[lang]["lang_selected"], parse_mode="Markdown")
    return WAITING_FOR_PKG

async def process_package(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    lang = context.user_data.get("lang", "fa")
    pkg_name = update.message.text.strip().lower()
    
    # UX: Show typing action
    await update.message.chat.send_action(action="typing")
    
    # Step 1: Notify user
    status_msg = await update.message.reply_text(TEXTS[lang]["analyzing"])
    
    # Step 2: Fetch files
    success, content = fetch_aur_files(pkg_name)
    if not success:
        await status_msg.edit_text(TEXTS[lang]["not_found"] if "does not exist" in content or "Git clone failed" in content else TEXTS[lang]["error_fetch"])
        await update.message.reply_text(TEXTS[lang]["prompt_retry"])
        return WAITING_FOR_PKG
        
    # Step 3: Analyze with AI
    await update.message.chat.send_action(action="typing") # Keep typing indicator alive
    analysis = analyze_with_ai(content, lang)
    
    if not analysis:
        await status_msg.edit_text(TEXTS[lang]["error_ai"])
        await update.message.reply_text(TEXTS[lang]["prompt_retry"])
        return WAITING_FOR_PKG
        
    # Step 4: Format and send result
    risk_emojis = {"LOW": "🟢", "MEDIUM": "🟡", "HIGH": "🟠", "CRITICAL": "🔴"}
    risk_level = analysis.get("risk_level", "UNKNOWN")
    emoji = risk_emojis.get(risk_level, "⚪")
    
    safe_status = "✅ **امن (Safe)**" if analysis.get("is_safe") else "⚠️ **دارای ریسک (Risky)**"
    
    report = f"{emoji} **Security Report for `{pkg_name}`**\n\n"
    report += f"🛡️ **Status:** {safe_status}\n"
    report += f"📊 **Risk Level:** {risk_level}\n\n"
    report += f"📝 **Summary:**\n{analysis.get('summary')}\n\n"
    
    issues = analysis.get("issues", [])
    if issues:
        report += f"🚨 **Issues Found ({len(issues)}):**\n"
        for i, issue in enumerate(issues, 1):
            report += f"**{i}. {issue.get('file')}** (Line/Area: `{issue.get('line_or_area')}`)\n"
            report += f"   🔸 *Desc:* {issue.get('description')}\n"
            report += f"   🔹 *Fix:* {issue.get('recommendation')}\n\n"
    else:
        report += "✅ **No specific issues found.**\n\n"
        
    report += f"_{TEXTS[lang]['prompt_retry']}_ "

    # Edit the "analyzing" message to show the final report
    await status_msg.edit_text(report, parse_mode="Markdown")
    return WAITING_FOR_PKG

async def cancel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    lang = context.user_data.get("lang", "fa")
    await update.message.reply_text(TEXTS[lang]["cancel"])
    return ConversationHandler.END

# --- Main Execution ---
def main() -> None:
    app = Application.builder().token(TELEGRAM_TOKEN).build()
    
    conv_handler = ConversationHandler(
        entry_points=[CommandHandler("start", start)],
        states={
            CHOOSING_LANG: [
                MessageHandler(filters.Regex("^(lang_en|lang_fa)$"), choose_lang) # Handled via callback, but kept for structure
            ],
            WAITING_FOR_PKG: [
                MessageHandler(filters.TEXT & ~filters.COMMAND, process_package),
                CommandHandler("cancel", cancel)
            ]
        },
        fallbacks=[CommandHandler("cancel", cancel)]
    )
    
    # Override the callback handler for language selection
    app.add_handler(CommandHandler("start", start))
    app.add_handler(MessageHandler(filters.Regex("^lang_(en|fa)$"), choose_lang)) # Catch callback as message if needed, but better:
    app.add_handler(ConversationHandler(
        entry_points=[CommandHandler("start", start)],
        states={
            CHOOSING_LANG: [
                # We handle callback_query separately
            ],
            WAITING_FOR_PKG: [
                MessageHandler(filters.TEXT & ~filters.COMMAND, process_package),
            ]
        },
        fallbacks=[CommandHandler("cancel", cancel)]
    ))
    
    # Proper callback handler for inline keyboard
    app.add_handler(MessageHandler(filters.Regex("^lang_(en|fa)$"), choose_lang)) # Fallback for regex
    
    # Better approach for callback:
    from telegram.ext import CallbackQueryHandler
    app.add_handler(CallbackQueryHandler(choose_lang, pattern="^lang_(en|fa)$"))

    logger.info("Bot is starting...")
    app.run_polling(allowed_updates=Update.ALL_TYPES)

if __name__ == "__main__":
    main()
