"""Scam texts and emails in Spanish, Portuguese, German, Turkish and French, and the
honest messages closest to them. Every message here is invented, and every link
goes to a made-up site."""

import time

import pytest

from threadline.abroad import abroad_findings, language, plain, posing_sender, story
from threadline.content import content_findings, detect_language
from threadline.scanner import SUSPICIOUS_AT, scan
from threadline.sms import scan_sms

LINK = "https://k7m2-info.com/a9"
TEXT_SCAMS = {
 "es": [
  "Correos: su paquete está retenido en aduana. Pague la tasa de 1,99 € aquí: " + LINK,
  "BBVA: su cuenta ha sido bloqueada por actividad sospechosa. Verifique su identidad en " + LINK,
  "Agencia Tributaria: tiene un reembolso pendiente de 312,40 €. Solicítelo antes de 24 horas: " + LINK,
  "Santander: hemos detectado un acceso no autorizado. Si no ha sido usted, confirme sus datos aquí " + LINK,
  "DGT: tiene una multa pendiente de pago. Evite el embargo pagando hoy en " + LINK,
  "Tu paquete no pudo ser entregado por dirección incompleta. Actualiza tus datos: " + LINK,
  "Hacienda: aviso de embargo de su cuenta por deuda pendiente. Regularice su situación en " + LINK,
  "CaixaBank: su tarjeta ha sido suspendida temporalmente. Reactívela aquí: " + LINK,
 ],
 "de": [
  "DHL: Ihr Paket konnte nicht zugestellt werden. Bitte bestätigen Sie Ihre Adresse und zahlen Sie 1,99 € Zollgebühr: " + LINK,
  "Sparkasse: Ihr Konto wurde vorübergehend gesperrt. Bestätigen Sie Ihre Identität unter " + LINK,
  "Finanzamt: Sie haben Anspruch auf eine Steuerrückerstattung von 412,60 €. Jetzt beantragen: " + LINK,
  "Letzte Mahnung: offene Forderung von 89,90 €. Zahlen Sie sofort, sonst übergeben wir an das Inkasso. " + LINK,
  "Ihre pushTAN-Registrierung läuft ab. Aktualisieren Sie jetzt Ihre Daten: " + LINK,
  "Deutsche Post: Ihre Sendung liegt beim Zoll. Zollgebühr von 2,49 € begleichen: " + LINK,
  "Volksbank: Ungewöhnliche Anmeldung festgestellt. Wenn Sie das nicht waren, sichern Sie Ihr Konto: " + LINK,
  "Ihr Paket wartet auf Zustellung. Bitte aktualisieren Sie Ihre Lieferadresse: " + LINK,
 ],
 "pt": [
  "CTT: a sua encomenda está retida na alfândega. Pague a taxa alfandegária de 1,99 € em " + LINK,
  "Itaú: sua conta foi bloqueada por atividade suspeita. Confirme seus dados em " + LINK,
  "Receita Federal: seu CPF está irregular. Regularize sua dívida hoje para evitar bloqueio: " + LINK,
  "Correios: sua encomenda foi taxada. Pague R$ 24,90 para liberar a entrega: " + LINK,
  "Millennium BCP: detetámos um acesso não autorizado. Se não foi você, valide a sua identidade em " + LINK,
  "Aviso final: dívida pendente de R$ 389,00 em seu nome. Evite o protesto e pague agora " + LINK,
  "Finanças: tem um reembolso de IRS de 312,40 € disponível. Reclame aqui " + LINK,
  "Nubank: sua conta será suspensa em 24 horas. Atualize seus dados: " + LINK,
 ],
 "tr": [
  "PTT Kargo: Kargonuz teslim edilemedi. Adres bilgilerinizi güncellemek için tıklayın: " + LINK,
  "Ziraat Bankası: Hesabınız askıya alınmıştır. Kimliğinizi doğrulamak için: " + LINK,
  "Sayın müşterimiz, hesabınızda şüpheli işlem tespit edildi. Bilgilerinizi hemen doğrulayın " + LINK,
  "Gümrük vergisi ödenmediği için gönderiniz bekletiliyor. 29,90 TL ödeme yapın: " + LINK,
  "Adınıza icra takibi başlatılmıştır. Haciz işlemi başlamadan borcunuzu ödeyin: " + LINK,
  "Hukuk Bürosu: borcunuz nedeniyle dosyanız icraya gönderilecek. Uzlaşma için hemen tıklayın " + LINK,
  "e-Devlet: 1.250 TL vergi iadeniz hazır. Almak için kart bilgilerinizi girin: " + LINK,
  "Garanti BBVA: şifreniz sıfırlanmıştır. Siz yapmadıysanız hemen giriş yapın " + LINK,
  "İŞ BANKASI: HESABINIZ BLOKE EDİLMİŞTİR. KİMLİK DOĞRULAMASI İÇİN TIKLAYIN " + LINK,
 ],
 "fr": [
  "Desjardins : votre compte est suspendu. Vérifiez votre identité pour le réactiver : " + LINK,
  "ARC : dernier avis avant mise en demeure. Réglez votre solde d'impôt aujourd'hui : " + LINK,
  "Postes Canada : colis en attente, frais de douane de 3,49 $ à régler : " + LINK,
 ],
}
TEXT_ORDINARY = {
 "es": [
  "Hola mamá, ya llegó el paquete de la abuela, mañana te lo llevo",
  "Correos: su envío 3ES1234 será entregado hoy entre 10 y 14 h. Consulte en https://www.correos.es",
  "BBVA: nunca te pediremos tus claves ni códigos por SMS. Si recibes un mensaje así, no respondas.",
  "Tu código de verificación de BBVA es 448120. No lo compartas con nadie.",
  "Recuerda que el plazo de la declaración de la renta termina el 30 de junio. Agencia Tributaria https://sede.agenciatributaria.gob.es",
  "Oye, ¿me pasas la contraseña del wifi? Estoy en el salón",
  "Tu cita en el centro de salud es el martes a las 9:30. Para cancelar responde NO.",
  "Le confirmamos el pago de 45,00 € de su recibo de luz. Gracias, Iberdrola",
  "¿Pagaste la multa del coche? Me llegó una carta de la DGT a casa",
  "La cuenta del restaurante fue 84 €, ¿te hago un Bizum?",
  "Mi cuenta de Instagram está bloqueada otra vez, ¿me ves las fotos?",
  "El paquete está en la aduana, dice mi primo que tarda una semana más",
 ],
 "de": [
  "Hi Schatz, das Paket von Oma ist angekommen, ich bringe es morgen vorbei",
  "DHL: Ihre Sendung 00340434 wird heute zwischen 10 und 14 Uhr zugestellt. Sendungsverfolgung: https://www.dhl.de",
  "Sparkasse: Wir fragen niemals per SMS nach PIN, TAN oder Passwort. Geben Sie diese nie weiter.",
  "Ihr Bestätigungscode lautet 448120. Geben Sie ihn nicht weiter.",
  "Erinnerung: Ihre Steuererklärung ist bis 31. Juli fällig. Mehr unter https://www.elster.de",
  "Kannst du mir das WLAN-Passwort schicken? Bin im Wohnzimmer",
  "Ihr Termin beim Zahnarzt ist am Dienstag um 9:30. Absagen bitte telefonisch.",
  "Vielen Dank für Ihre Zahlung von 45,00 €. Ihre Stadtwerke",
  "Hast du die Mahnung vom Fitnessstudio gesehen? Ich zahle das morgen",
  "Die Rechnung vom Restaurant war 84 €, ich schicke dir das per PayPal",
  "Mein Konto bei Instagram ist gesperrt, kannst du meine Fotos sehen?",
  "Das Paket hängt beim Zoll fest, sagt mein Bruder, dauert noch eine Woche",
 ],
 "pt": [
  "Oi mãe, a encomenda da vó chegou, amanhã eu levo aí",
  "CTT: a sua encomenda RR123456PT será entregue hoje. Acompanhe em https://www.ctt.pt",
  "Itaú: nunca pedimos sua senha por SMS. Não compartilhe seus códigos.",
  "Seu código de verificação é 448120. Não compartilhe com ninguém.",
  "Lembrete: o prazo da declaração do Imposto de Renda termina em 31 de maio. https://www.gov.br/receitafederal",
  "Me passa a senha do wifi? Tô na sala",
  "Sua consulta está marcada para terça às 9h30. Para cancelar responda NAO.",
  "Recebemos o seu pagamento de 45,00 €. Obrigado, EDP",
  "Você pagou a conta do restaurante? Deu R$ 84, te mando um Pix",
  "A dívida do carro eu quito mês que vem, fica tranquilo",
  "Minha conta do Instagram foi bloqueada de novo, você vê minhas fotos?",
  "A encomenda ficou na alfândega, meu primo disse que demora mais uma semana",
 ],
 "tr": [
  "Anne kargo geldi, yarın getiririm",
  "Yurtiçi Kargo: 123456 nolu gönderiniz bugün teslim edilecektir. Takip: https://www.yurticikargo.com",
  "Bankamız sizden asla SMS ile şifre istemez. Şifrenizi kimseyle paylaşmayın.",
  "Doğrulama kodunuz 448120. Bu kodu kimseyle paylaşmayın.",
  "Hatırlatma: gelir vergisi beyannamesi için son gün 31 Mart. https://www.gib.gov.tr",
  "Wifi şifresini atar mısın? Salondayım",
  "Diş hekimi randevunuz salı saat 9:30'da. İptal için bizi arayın.",
  "45,00 TL ödemeniz alınmıştır. Teşekkür ederiz.",
  "Restoran hesabı 840 TL tuttu, sana IBAN atıyorum",
  "Avukat arkadaşım icra dosyasına bakacakmış, akşam konuşuruz",
  "Instagram hesabım yine askıya alındı, fotoğraflarımı görebiliyor musun?",
  "Kargo gümrükte takıldı, kuzenim bir hafta daha sürer dedi",
 ],
 "fr": [
  "Postes Canada : votre colis sera livré aujourd'hui. Suivi : https://www.postescanada.ca",
  "ARC : votre avis de cotisation est disponible dans Mon dossier. Nous ne demandons jamais de paiement par texto.",
  "Salut! Le colis de mamie est arrivé, je te l'apporte demain",
  "Peux-tu m'envoyer le mot de passe du wifi?",
 ],
}


def mail(sender, subject, body, proven=False):
    """An email. A `proven` one carries the passed sign-in checks real mail from that company has."""
    site = sender.rsplit("@", 1)[1].rstrip(">")
    top = (f"Authentication-Results: mx.example.com; spf=pass smtp.mailfrom={site}; dkim=pass header.d={site}; "
           f"dmarc=pass header.from={site}\n") if proven else ""
    return top + (f"From: {sender}\nTo: cliente@example.com\nSubject: {subject}\nDate: Fri, 01 Jan 2027 10:00:00 +0000\n"
            "MIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n\n" + body + "\n")


EMAIL_SCAMS = {
 "es": [
  mail("BBVA <seguridad@bbva-avisos-clientes.com>", "Su cuenta ha sido suspendida",
       "Estimado cliente:\n\nHemos detectado actividad sospechosa en su cuenta y la hemos suspendida temporalmente. "
       "Para reactivarla, verifique su identidad en las próximas 24 horas:\n\n" + LINK + "\n\nSi no lo hace, su cuenta será cancelada.\n\nAtentamente,\nDepartamento de Seguridad"),
  mail("Correos <envios@correos-aduana-es.com>", "Su paquete está retenido",
       "Hola,\n\nSu paquete está retenido en nuestro centro de aduanas. Para liberarlo debe pagar la tasa de 1,99 €.\n\n"
       "Pague aquí: " + LINK + "\n\nGracias,\nCorreos"),
  mail("Agencia Tributaria <notificaciones@aeat-reembolso.com>", "Aviso de embargo",
       "Estimado contribuyente:\n\nLe informamos que existe una deuda pendiente a su nombre. Si no regulariza su situación hoy, "
       "se procederá al embargo de su cuenta.\n\nRegularice aquí: " + LINK + "\n\nAgencia Tributaria"),
 ],
 "de": [
  mail("Sparkasse <kundenservice@sparkasse-sicherheit24.com>", "Ihr Konto wurde gesperrt",
       "Sehr geehrter Kunde,\n\nwir haben ungewöhnliche Aktivitäten auf Ihrem Konto festgestellt und es vorübergehend gesperrt. "
       "Bitte bestätigen Sie Ihre Identität innerhalb von 24 Stunden:\n\n" + LINK + "\n\nMit freundlichen Grüßen\nIhre Sparkasse"),
  mail("DHL <paket@dhl-zustellung-info.com>", "Ihr Paket wartet",
       "Hallo,\n\nIhr Paket konnte nicht zugestellt werden, da eine Zollgebühr von 2,49 € offen ist. "
       "Bitte zahlen Sie die Gebühr hier: " + LINK + "\n\nIhr DHL Team"),
  mail("Inkasso Büro <forderung@inkasso-mahnstelle.com>", "Letzte Mahnung",
       "Sehr geehrte Damen und Herren,\n\ntrotz mehrfacher Mahnung ist die offene Forderung von 189,90 € nicht beglichen. "
       "Zahlen Sie sofort, sonst leiten wir rechtliche Schritte ein.\n\nJetzt zahlen: " + LINK + "\n\nInkasso Büro"),
 ],
 "pt": [
  mail("Itaú <seguranca@itau-clientes-online.com>", "Sua conta foi bloqueada",
       "Prezado cliente,\n\nidentificamos atividade suspeita e sua conta foi bloqueada. Para desbloquear, confirme seus dados em até 24 horas:\n\n"
       + LINK + "\n\nAtenciosamente,\nItaú"),
  mail("CTT <encomendas@ctt-alfandega-pt.com>", "Encomenda retida",
       "Olá,\n\na sua encomenda está retida na alfândega. Pague a taxa alfandegária de 1,99 € para libertar a entrega:\n\n" + LINK + "\n\nCTT"),
  mail("Receita Federal <notificacao@receita-regularizar.com>", "Pendência no seu CPF",
       "Prezado contribuinte,\n\nconsta uma dívida pendente no seu CPF. Regularize hoje para evitar o bloqueio dos seus bens.\n\n"
       "Regularizar agora: " + LINK + "\n\nReceita Federal"),
 ],
 "tr": [
  mail("Ziraat Bankası <guvenlik@ziraat-musteri-destek.com>", "Hesabınız askıya alındı",
       "Sayın müşterimiz,\n\nhesabınızda şüpheli işlem tespit edildi ve hesabınız askıya alındı. Kimliğinizi 24 saat içinde doğrulayın:\n\n"
       + LINK + "\n\nZiraat Bankası"),
  mail("PTT Kargo <kargo@ptt-teslimat-bilgi.com>", "Kargonuz bekliyor",
       "Merhaba,\n\nkargonuz gümrük vergisi ödenmediği için teslim edilemedi. 29,90 TL ödeme yapmak için tıklayın:\n\n" + LINK + "\n\nPTT Kargo"),
  mail("Hukuk Bürosu <icra@hukuk-burosu-tahsilat.com>", "İcra takibi hakkında",
       "Sayın borçlu,\n\nadınıza icra takibi başlatılmıştır. Haciz işlemi başlamadan uzlaşma için borcunuzu bugün ödeyin:\n\n" + LINK + "\n\nAv. Mehmet Yılmaz"),
 ],
 "fr": [
  mail("Desjardins <securite@desjardins-alerte-client.com>", "Votre compte est suspendu",
       "Bonjour,\n\nnous avons détecté une activité inhabituelle et votre compte est suspendu. Vérifiez votre identité dans les 24 heures :\n\n"
       + LINK + "\n\nService de sécurité Desjardins"),
  mail("Postes Canada <colis@postescanada-livraison.com>", "Colis en attente",
       "Bonjour,\n\nvotre colis est en attente au centre de tri. Des frais de douane de 3,49 $ doivent être réglés :\n\n" + LINK + "\n\nPostes Canada"),
  mail("Agence du revenu du Canada <avis@arc-remboursement.com>", "Mise en demeure",
       "Madame, Monsieur,\n\nvous avez un solde d'impôt impayé. Sans paiement aujourd'hui, une mise en demeure sera émise.\n\n"
       "Payez ici : " + LINK + "\n\nAgence du revenu du Canada"),
 ],
}
EMAIL_ORDINARY = {
 "es": [
  mail("Lucía <lucia.martin@gmail.com>", "Fotos del viaje",
       "Hola Ana,\n\nte mando las fotos del viaje. El paquete con los regalos ya está en la aduana, mi primo dice que tarda una semana.\n\nUn abrazo,\nLucía"),
  mail("Correos <noreply@correos.es>", "Su envío está en camino",
       "Hola,\n\nsu envío 3ES1234 será entregado mañana. Puede consultar el estado en https://www.correos.es\n\nCorreos", proven=True),
  mail("BBVA <avisos@bbva.es>", "Nuevo extracto disponible",
       "Hola,\n\nya tienes disponible tu extracto mensual en la app. Recuerda que nunca te pediremos tu contraseña por correo.\n\nBBVA https://www.bbva.es", proven=True),
 ],
 "de": [
  mail("Jonas <jonas.weber@gmx.de>", "Fotos vom Wochenende",
       "Hallo Lena,\n\nanbei die Fotos. Das Paket von Oma hängt noch beim Zoll, dauert wohl eine Woche.\n\nLiebe Grüße\nJonas"),
  mail("DHL <noreply@dhl.de>", "Ihre Sendung kommt heute",
       "Hallo,\n\nIhre Sendung 00340434 wird heute zugestellt. Sendungsverfolgung: https://www.dhl.de\n\nIhr DHL Team", proven=True),
  mail("Sparkasse <info@sparkasse.de>", "Ihr Kontoauszug",
       "Guten Tag,\n\nIhr Kontoauszug steht im Online-Banking bereit. Wir fragen Sie niemals per E-Mail nach Ihrer PIN oder TAN.\n\nIhre Sparkasse https://www.sparkasse.de", proven=True),
 ],
 "pt": [
  mail("Mariana <mariana.souza@gmail.com>", "Fotos da viagem",
       "Oi Ana,\n\nsegue as fotos. A encomenda dos presentes ficou na alfândega, meu primo disse que demora uma semana.\n\nBeijos,\nMariana"),
  mail("CTT <noreply@ctt.pt>", "A sua encomenda está a caminho",
       "Olá,\n\na sua encomenda RR123456PT será entregue amanhã. Acompanhe em https://www.ctt.pt\n\nCTT", proven=True),
  mail("Itaú <comunicado@itau.com.br>", "Seu extrato chegou",
       "Olá,\n\nseu extrato mensal já está disponível no app. Lembre-se: nunca pedimos sua senha por e-mail.\n\nItaú https://www.itau.com.br", proven=True),
 ],
 "tr": [
  mail("Ayşe <ayse.demir@gmail.com>", "Tatil fotoğrafları",
       "Merhaba Elif,\n\nfotoğrafları gönderiyorum. Hediyelerin olduğu kargo gümrükte takıldı, bir hafta daha sürermiş.\n\nSevgiler,\nAyşe"),
  mail("Yurtiçi Kargo <bilgi@yurticikargo.com>", "Gönderiniz yolda",
       "Merhaba,\n\n123456 nolu gönderiniz yarın teslim edilecektir. Takip için: https://www.yurticikargo.com\n\nYurtiçi Kargo", proven=True),
  mail("Ziraat Bankası <bilgi@ziraatbank.com.tr>", "Hesap özetiniz hazır",
       "Sayın müşterimiz,\n\nhesap özetiniz internet şubesinde hazır. Bankamız sizden asla e-posta ile şifre istemez.\n\nZiraat Bankası https://www.ziraatbank.com.tr", proven=True),
 ],
 "fr": [
  mail("Julie <julie.roy@videotron.ca>", "Photos du chalet",
       "Salut Marie,\n\nvoici les photos. Le colis de mamie est bloqué à la douane, ça va prendre une semaine.\n\nBisous,\nJulie"),
  mail("Postes Canada <noreply@postescanada.ca>", "Votre colis arrive",
       "Bonjour,\n\nvotre colis sera livré demain. Suivi : https://www.postescanada.ca\n\nPostes Canada", proven=True),
  mail("Desjardins <info@desjardins.com>", "Votre relevé est prêt",
       "Bonjour,\n\nvotre relevé mensuel est disponible dans AccèsD. Nous ne vous demanderons jamais votre mot de passe par courriel.\n\nDesjardins https://www.desjardins.com", proven=True),
 ],
}

# Honest texts with a link we don't know: shops, gyms, friends.
TEXT_ORDINARY_LINKED = {
 "es": [
  "Hola! Te paso el enlace de las fotos de la boda: https://fotos-boda-lucia.example/album",
  "Tu pedido 4471 ha sido enviado. Sigue tu envío aquí: https://tiendaroja.example/seguimiento",
  "Tu paquete de Tienda Roja está en camino y llegará el viernes. Detalles: https://tiendaroja.example/p/4471",
  "Gimnasio Activa: tu cuota de enero ya está disponible en la app. Consulta tu cuenta en https://activa.example",
  "Recordatorio: tu cita de ITV es mañana a las 10. Cambia la cita en https://itvmadrid.example",
  "Hemos recibido tu devolución. El reembolso de 19,90 € llegará a tu tarjeta en 5 días. https://modashop.example/pedidos",
  "Tu pedido está retenido en aduana, lo sentimos. Te avisaremos cuando salga. https://tiendaroja.example",
 ],
 "de": [
  "Hier der Link zu den Hochzeitsfotos: https://fotos-lena.example/album",
  "Ihre Bestellung 4471 wurde versandt. Sendungsverfolgung: https://shop-rot.example/tracking",
  "Ihr Paket ist unterwegs und kommt am Freitag. Details: https://shop-rot.example/p/4471",
  "Fitnessstudio: Ihr Mitgliedskonto ist aktualisiert, neue Kurse unter https://fit-studio.example",
  "Erinnerung: Ihr Termin beim TÜV ist morgen um 10 Uhr. Termin ändern: https://tuev-termin.example",
  "Ihre Rücksendung ist angekommen. Die Erstattung von 19,90 € erfolgt in 5 Tagen. https://modeshop.example/konto",
  "Ihr Paket hängt leider beim Zoll, wir melden uns, sobald es weitergeht. https://shop-rot.example",
 ],
 "pt": [
  "Oi! Segue o link das fotos do casamento: https://fotos-mariana.example/album",
  "Seu pedido 4471 foi enviado. Acompanhe a entrega em https://lojavermelha.example/rastreio",
  "Sua encomenda está a caminho e chega sexta. Detalhes: https://lojavermelha.example/p/4471",
  "Academia Fit: sua mensalidade de janeiro já está disponível no app. Veja sua conta em https://academiafit.example",
  "Recebemos sua devolução. O reembolso de R$ 59,90 cai no seu cartão em 5 dias. https://modaloja.example/pedidos",
  "Sua encomenda ficou retida na alfândega, avisaremos quando for liberada. https://lojavermelha.example",
 ],
 "tr": [
  "Düğün fotoğraflarının linki: https://foto-ayse.example/album",
  "4471 numaralı siparişiniz kargoya verildi. Takip: https://kirmizimagaza.example/takip",
  "Kargonuz yolda, cuma günü teslim edilecek. Detaylar: https://kirmizimagaza.example/p/4471",
  "Spor salonu: ocak aidatınız uygulamada hazır. Hesabınızı görmek için https://sporsalonu.example",
  "İadeniz alındı. 199 TL iade tutarı 5 gün içinde kartınıza yansıyacak. https://modamagaza.example/siparis",
  "Kargonuz gümrükte bekliyor, çıkınca size haber vereceğiz. https://kirmizimagaza.example",
 ],
 "fr": [
  "Voici le lien des photos du mariage : https://photos-julie.example/album",
  "Votre commande 4471 a été expédiée. Suivi de livraison : https://boutiquerouge.example/suivi",
 ],
}


# Honest emails that tell part of a story and link somewhere else.
EMAIL_ORDINARY_LINKED = {
 "es": [
  mail("Gimnasio Activa <cobros@gimnasioactiva.es>", "Recordatorio de pago",
       "Hola Ana,\n\ntienes una deuda pendiente de pago de 45 € por la cuota de diciembre. Puedes pagar en recepción o en "
       "https://pagos-gimnasio.example/ana\n\nGracias,\nGimnasio Activa"),
  mail("Tienda Roja <pedidos@tiendaroja.es>", "Tu pedido va en camino",
       "Hola,\n\ntu paquete va en camino y llegará el viernes. Síguelo aquí: https://track.envios-partner.example/4471\n\nTienda Roja"),
 ],
 "de": [
  mail("Stadtwerke Musterstadt <rechnung@stadtwerke-musterstadt.de>", "Zahlungserinnerung",
       "Guten Tag,\n\nunsere Forderung über 45 € für Dezember ist noch offen. Bitte zahlen Sie bis zum 15. Januar unter "
       "https://portal.swm-kunden.example\n\nIhre Stadtwerke"),
  mail("Shop Rot <versand@shop-rot.de>", "Ihr Paket ist unterwegs",
       "Hallo,\n\nIhr Paket ist unterwegs und kommt am Freitag. Sendungsverfolgung: https://track.versandpartner.example/4471\n\nShop Rot"),
 ],
 "pt": [
  mail("Academia Fit <cobranca@academiafit.com.br>", "Mensalidade em aberto",
       "Oi Ana,\n\nsua mensalidade de dezembro está pendente. Você pode pagar na recepção ou em https://pagamentos-academia.example/ana\n\nAcademia Fit"),
  mail("Loja Vermelha <pedidos@lojavermelha.com.br>", "Seu pedido foi enviado",
       "Olá,\n\nsua encomenda está a caminho e chega sexta. Acompanhe: https://rastreio.parceiro.example/4471\n\nLoja Vermelha"),
 ],
 "tr": [
  mail("Spor Salonu <odeme@sporsalonu.com.tr>", "Aidat hatırlatması",
       "Merhaba Elif,\n\naralık aidatınız henüz ödenmedi. Resepsiyonda ya da https://odeme-salon.example/elif adresinden ödeyebilirsiniz.\n\nSpor Salonu"),
  mail("Kırmızı Mağaza <siparis@kirmizimagaza.com.tr>", "Siparişiniz kargoda",
       "Merhaba,\n\nkargonuz yolda, cuma günü teslim edilecek. Takip: https://takip.kargo-ortak.example/4471\n\nKırmızı Mağaza"),
 ],
}

ALL_SCAM_TEXTS = [(lang, text) for lang, texts in TEXT_SCAMS.items() for text in texts]
ALL_ORDINARY_TEXTS = [text for group in (TEXT_ORDINARY, TEXT_ORDINARY_LINKED) for texts in group.values() for text in texts]


def titles(case):
    return [f.title for f in case.findings]


@pytest.mark.parametrize("lang, text", ALL_SCAM_TEXTS)
def test_a_scam_text_tells_a_story_and_warns(lang, text):
    assert story(text), text
    case = scan_sms(text, offline=True)
    assert case.score >= SUSPICIOUS_AT, (case.score, titles(case))


@pytest.mark.parametrize("lang, text", [(lang, text) for lang, text in ALL_SCAM_TEXTS if lang != "fr"])
def test_the_language_is_known(lang, text):
    assert language(text, plain(text)) == lang


@pytest.mark.parametrize("lang, text", ALL_SCAM_TEXTS)
def test_the_words_alone_say_nothing_without_a_link(lang, text):
    assert abroad_findings(text, False) == []


@pytest.mark.parametrize("text", ALL_ORDINARY_TEXTS)
def test_an_honest_text_stays_clean(text):
    case = scan_sms(text, offline=True)
    assert case.score < SUSPICIOUS_AT, (case.score, titles(case))


@pytest.mark.parametrize("text", ALL_ORDINARY_TEXTS)
def test_an_honest_text_tells_no_story_even_beside_an_unknown_link(text):
    assert abroad_findings(text, True) == []


@pytest.mark.parametrize("lang, raw", [(lang, raw) for lang, mails in EMAIL_SCAMS.items() for raw in mails])
def test_a_scam_email_warns(lang, raw):
    case = scan(raw, offline=True)
    assert case.score >= SUSPICIOUS_AT, (case.score, titles(case))


@pytest.mark.parametrize("raw", [raw for group in (EMAIL_ORDINARY, EMAIL_ORDINARY_LINKED) for mails in group.values() for raw in mails])
def test_an_honest_email_stays_clean(raw):
    case = scan(raw, offline=True)
    assert case.score < SUSPICIOUS_AT, (case.score, titles(case))


@pytest.mark.parametrize("text", [
    "Ziraat Bankasi: Hesabiniz askiya alinmistir. Kimliginizi dogrulamak icin: " + LINK,
    "ZIRAAT BANKASI: HESABINIZ ASKIYA ALINMISTIR. KIMLIGINIZI DOGRULAMAK ICIN: " + LINK,
    "SPARKASSE: IHR KONTO WURDE VORÜBERGEHEND GESPERRT. BESTÄTIGEN SIE IHRE IDENTITÄT UNTER " + LINK,
    "Sparkasse: Ihr Konto wurde voruebergehend gesperrt. Bestatigen Sie Ihre Identitat unter " + LINK,
    "Correos: su paquete esta retenido en aduana. Pague la tasa de 1,99 EUR aqui: " + LINK,
])
def test_the_way_it_is_typed_does_not_matter(text):
    assert story(text) and abroad_findings(text, True)


def test_turkish_is_a_language_with_its_own_phrases():
    text = "Sayın müşterimiz, hesabınız askıya alınmıştır. Kimliğinizi 24 saat içinde doğrulayın."
    assert detect_language(text) == "tr"
    lang, findings, matched = content_findings(text)
    assert lang == "tr" and "hesabiniz askiya alin" in matched and findings


@pytest.mark.parametrize("text", [
    "Your account has been suspended. Verify your identity here: " + LINK,
    "Your parcel is held at customs. Pay the fee of $1.99 here: " + LINK,
    "Uw pakket is onderweg. Controleer je zending met Track and Trace en betaal de kosten voor bezorging " + LINK,
])
def test_other_languages_are_left_to_the_other_checks(text):
    assert story(text) is None


@pytest.mark.parametrize("shown, domain", [
    ("BBVA", "bbva-avisos-clientes.com"), ("Correos", "correos-aduana-es.com"), ("Itaú", "itau-clientes-online.com"),
    ("Sparkasse", "sparkasse-sicherheit24.com"), ("PTT Kargo", "ptt-teslimat-bilgi.com"),
    ("Agencia Tributaria", "aeat-reembolso.com"), ("Receita Federal", "receita-regularizar.com"),
    ("Gelir İdaresi", "gib-vergi-iade.com"),
])
def test_a_name_borrowed_by_an_address_is_seen(shown, domain):
    assert posing_sender(shown, domain)


@pytest.mark.parametrize("shown, domain", [
    ("BBVA", "bbva.es"), ("Sparkasse", "sparkasse-koelnbonn.de"), ("Ziraat Katılım", "ziraat-katilim.com.tr"),
    ("Agencia Tributaria", "correo.aeat.es"), ("Receita Federal", "receita.fazenda.gov.br"),
    ("Gelir İdaresi", "gib.gov.tr"), ("Kundenservice", "shop-kunden.de"), ("Lucía", "gmail.com"),
    ("Stadtwerke Musterstadt", "stadtwerke-musterstadt.de"), ("Finanças", "at.gov.pt"),
])
def test_an_address_of_its_own_is_not_borrowed(shown, domain):
    assert not posing_sender(shown, domain)


@pytest.mark.parametrize("odd", [" ", "\t", "a", "cuenta ", "hesabiniz askiya ", "Konto gesperrt. ", "paquete retenido pague "])
def test_long_odd_text_is_read_quickly(odd):
    started = time.process_time()
    for _ in range(5):
        story(odd * 2000)
    assert time.process_time() - started < 1


# Honest parcel notices that say there is nothing to pay, or that it is paid already.
SHOP = "https://tiendaroja.example/p/4471"
PAID_PARCEL_TEXTS = {
 "es": [
  "Su pedido está retenido en aduana. Los gastos de envío ya están pagados, no tiene que pagar nada. Confirme la entrega en " + SHOP,
  "Tu paquete está en espera de entrega. No se requiere ningún pago, ya está pagado. Sigue tu envío: " + SHOP,
 ],
 "pt": [
  "A sua encomenda está retida na alfândega. A taxa já está paga, sem pagamento adicional. Confirme a entrega em " + SHOP,
  "Sua encomenda aguarda entrega. Não é necessário pagamento, a taxa já foi paga. Acompanhe: " + SHOP,
 ],
 "de": [
  "Ihr Paket wartet auf Zustellung. Keine Zahlung erforderlich, die Gebühr ist bereits bezahlt. Sendungsverfolgung: " + SHOP,
  "Ihre Sendung liegt beim Zoll. Die Zollgebühr wurde bereits bezahlt, Sie müssen nichts zahlen. Bestätigen Sie die Zustellung: " + SHOP,
 ],
 "tr": [
  "Kargonuz teslimat için bekletiliyor. Ödeme gerekmez, gümrük ücreti ödendi. Takip için tıklayın: " + SHOP,
  "Kargonuz beklemede. Ödeme gerekmiyor, ücret ödendi. Teslimatı onaylamak için tıklayın: " + SHOP,
 ],
 "fr": [
  "Votre colis est retenu à la douane. Les frais de douane sont déjà payés, aucun paiement requis. Cliquez pour le suivi : " + SHOP,
  "Votre colis est en attente de livraison. Aucun paiement requis, les frais sont déjà payés. Suivi : " + SHOP,
 ],
}
PAID_PARCEL_EMAILS = {
 "es": mail("Tienda Roja <pedidos@tiendaroja.es>", "Tu paquete",
            "Hola,\n\ntu paquete está retenido en aduana. Los gastos de aduana ya están pagados, no se requiere ningún pago. "
            "Confirme la entrega aquí: " + SHOP + "\n\nTienda Roja"),
 "pt": mail("Loja Vermelha <pedidos@lojavermelha.com.br>", "Sua encomenda",
            "Olá,\n\nsua encomenda está retida na alfândega. A taxa já foi paga, não é necessário pagamento. Confirme a entrega: "
            + SHOP + "\n\nLoja Vermelha"),
 "de": mail("Shop Rot <versand@shop-rot.de>", "Ihr Paket",
            "Hallo,\n\nIhr Paket liegt beim Zoll. Die Zollgebühr ist bereits bezahlt, keine Zahlung erforderlich. "
            "Bestätigen Sie die Zustellung: " + SHOP + "\n\nShop Rot"),
 "tr": mail("Kırmızı Mağaza <siparis@kirmizimagaza.com.tr>", "Kargonuz",
            "Merhaba,\n\nkargonuz gümrükte bekletiliyor. Gümrük ücreti ödendi, ödeme gerekmez. Teslimatı onaylamak için tıklayın: "
            + SHOP + "\n\nKırmızı Mağaza"),
 "fr": mail("Boutique Rouge <commandes@boutiquerouge.ca>", "Votre colis",
            "Bonjour,\n\nvotre colis est retenu à la douane. Les frais de douane sont déjà payés, aucun paiement requis. "
            "Cliquez pour confirmer la livraison : " + SHOP + "\n\nBoutique Rouge"),
}


@pytest.mark.parametrize("lang, text", [(lang, text) for lang, texts in PAID_PARCEL_TEXTS.items() for text in texts])
def test_a_parcel_with_nothing_to_pay_tells_no_story(lang, text):
    assert story(text) is None
    assert abroad_findings(text, True) == []
    if lang != "fr":  # French texts are read first by the French check.
        case = scan_sms(text, offline=True)
        assert case.score < SUSPICIOUS_AT, (case.score, titles(case))


@pytest.mark.parametrize("lang", sorted(PAID_PARCEL_EMAILS))
def test_a_parcel_email_with_nothing_to_pay_stays_clean(lang):
    case = scan(PAID_PARCEL_EMAILS[lang], offline=True)
    assert case.score < SUSPICIOUS_AT, (case.score, titles(case))


@pytest.mark.parametrize("text", [
    "Ihr Paket wartet auf Zustellung. Die Zollgebühr wurde noch nicht bezahlt. Bitte zahlen Sie hier: " + LINK,
    "Gümrük vergisi ödenmediği için gönderiniz bekletiliyor. 29,90 TL ödeme yapın: " + LINK,
    "Kargonuz bekletiliyor, ödenmemiş gümrük ücreti var. Ödemek için tıklayın: " + LINK,
])
def test_a_parcel_still_unpaid_is_still_a_story(text):
    assert story(text) and abroad_findings(text, True)


# Short parcel notices that only say there is no fee, with a link beside them.
NO_FEE_TEXTS = {
 "es": "Su paquete está en espera de entrega. No es necesario pagar nada. Siga su envío aquí: " + LINK,
 "pt": "Sua encomenda aguarda entrega. Sem taxas. Confirme a entrega em " + LINK,
 "tr": "Kargonuz teslimat için bekletiliyor. Ücret yok. Takip için tıklayın: " + LINK,
 "de": "Ihr Paket liegt beim Zoll. Keine Gebühren. Bestätigen Sie die Zustellung: " + LINK,
 "fr": "Votre colis est en attente de livraison. Sans frais. Cliquez pour le suivi : " + LINK,
}
NO_FEE_MORE = [
 "Su paquete está en espera de entrega, sin costo. Siga su envío: " + LINK,
 "Su pedido está retenido en aduana, sin coste para usted. Confirme la entrega: " + LINK,
 "Su paquete está en espera. No hay que pagar nada. Confirme la entrega: " + LINK,
 "Su paquete está en espera de entrega, el envío es gratis. Confirme la entrega: " + LINK,
 "Sua encomenda está retida na alfândega, sem custos para você. Confirme a entrega: " + LINK,
 "Sua encomenda aguarda entrega, sem tarifa. Confirme a entrega: " + LINK,
 "Sua encomenda aguarda entrega. Não é necessário pagar. Confirme a entrega: " + LINK,
 "Sua encomenda aguarda entrega, nao precisa pagar nada. Confirme a entrega: " + LINK,
 "Kargonuz teslimat icin bekletiliyor. ucret yok. Takip icin tiklayin: " + LINK,
 "Kargonuz beklemede, teslimat ücretsiz. Onaylamak için tıklayın: " + LINK,
 "Kargonuz beklemede, ucretsiz teslimat. Onaylamak icin tiklayin: " + LINK,
 "Kargonuz beklemede. Ek ücret yok, ödeme gerekmez. Onaylamak için tıklayın: " + LINK,
 "Kargonuz beklemede. Odeme gerekmez. Onaylamak icin tiklayin: " + LINK,
 "Ihr Paket wartet auf Zustellung, keine gebuhren. Bestätigen Sie die Zustellung: " + LINK,
 "Ihr Paket liegt beim Zoll. Es fallen keine Gebühren an. Sendungsverfolgung: " + LINK,
 "Ihre Sendung wartet auf Zustellung, die Lieferung ist kostenlos. Bestätigen Sie die Zustellung: " + LINK,
 "Votre colis est en attente de livraison, aucun frais. Suivi : " + LINK,
 "Votre colis est en attente de livraison, pas de frais. Suivi : " + LINK,
 "Votre colis est retenu à la douane. Aucun paiement requis. Suivi : " + LINK,
 "Votre colis est en attente de livraison. Rien à payer. Suivi : " + LINK,
]


@pytest.mark.parametrize("lang", sorted(NO_FEE_TEXTS))
def test_a_parcel_with_no_fee_tells_no_story(lang):
    text = NO_FEE_TEXTS[lang]
    assert language(text, plain(text)) == lang
    assert story(text) is None
    assert abroad_findings(text, True) == []
    case = scan_sms(text, offline=True)
    assert "Parcel that needs something from you" not in titles(case)
    if lang != "fr":  # French texts are read first by the French check.
        assert case.score == 0, (case.score, titles(case))


@pytest.mark.parametrize("text", NO_FEE_MORE)
def test_other_ways_to_say_no_fee_tell_no_story(text):
    assert story(text) is None
    assert abroad_findings(text, True) == []


def test_a_german_noun_after_keine_is_not_a_new_sentence():
    # The English sentence finder would read "keine. Gebühren", and the notice would warn.
    case = scan_sms(NO_FEE_TEXTS["de"], offline=True)
    assert case.score == 0, (case.score, titles(case))


@pytest.mark.parametrize("text", [
    "Ihr Paket wartet auf Zustellung. Die Zollgebühr wurde noch nicht bezahlt. Bitte zahlen Sie: " + LINK,
    "Kargonuz bekletiliyor, ödenmemiş gümrük ücreti var. Ödeme yapın: " + LINK,
    "Votre colis est retenu à la douane, frais impayés. Payez les frais ici : " + LINK,
    "Su paquete está retenido en aduana, pago pendiente de la tasa. Pague aquí: " + LINK,
    "Sua encomenda está retida na alfândega, taxa pendente. Pague a taxa: " + LINK,
])
def test_an_unpaid_fee_with_a_link_still_warns(text):
    assert abroad_findings(text, True)
    assert scan_sms(text, offline=True).score >= SUSPICIOUS_AT


@pytest.mark.parametrize("text", [
    "No es necesario pagar nada por el envío. Su paquete está retenido en aduana, pague la tasa de 1,99 € aquí: " + LINK,
    "Sem taxas de envio. Sua encomenda está retida na alfândega, pague 9,90 R$ aqui: " + LINK,
    "Keine Gebühren für den Versand. Ihr Paket liegt beim Zoll, bitte zahlen Sie 1,99 € Zollgebühr: " + LINK,
    "Kargo ücreti yok. Kargonuz gümrükte bekletiliyor, lütfen 29,90 TL gümrük ücretini ödeyin: " + LINK,
    "Ihr Paket wartet auf Zustellung, keine Gebühren. Geben Sie Ihre Kreditkarte zur Bestätigung ein: " + LINK,
    "Su paquete está en espera, sin costo. Confirme la entrega con los datos de su tarjeta: " + LINK,
])
def test_no_fee_beside_a_real_demand_still_tells_the_story(text):
    assert story(text) and story(text)[0] == "parcel"
    assert abroad_findings(text, True)


# Turkish bank advice with no link: "never share your card details".
TURKISH_ADVICE = [
    "Kart bilgilerinizi kimseyle paylaşmayın.",
    "Kart bilgilerinizi, şifrenizi ve SMS ile gelen kodu kimseyle paylaşmayın. Bankamız bunları asla sormaz.",
    "Güvenliğiniz için kart numaranızı, son kullanma tarihi ve CVV kodunu kimseyle paylaşmayınız.",
    "Dolandırıcılara dikkat: kart bilgilerinizi ve şifrenizi telefonda, SMS ile veya e-postada kimseye vermeyin.",
    "Sayın müşterimiz, şüpheli işlem bildiren mesajlara itibar etmeyin. Kart bilgilerinizi ve doğrulama kodunu kimseyle paylaşmayın.",
    "Bankamız sizden asla kart bilgilerinizi istemez. Kart bilgilerinizi kimseyle paylaşmayın.",
]


@pytest.mark.parametrize("text", TURKISH_ADVICE)
def test_turkish_bank_advice_asks_for_nothing(text):
    _, findings, matched = content_findings(text, "tr", kind="sms")
    assert matched == [] and not [f for f in findings if f.severity == "warn"], matched
    case = scan_sms(text, offline=True)
    assert case.score == 0, (case.score, titles(case))


def test_turkish_advice_next_to_a_real_ask_still_warns():
    text = "Kart bilgilerinizi kimseyle paylaşmayın. Hesabınız bloke edildi, kart bilgilerinizi girin: " + LINK
    assert "kart bilgilerinizi" in content_findings(text, "tr", kind="sms")[2]
    assert scan_sms(text, offline=True).score >= SUSPICIOUS_AT
