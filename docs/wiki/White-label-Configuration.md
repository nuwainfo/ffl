# 🎨 White-label Configuration (Custom Branding)

Starting from **v3.8.8**, `ffl` allows you to fully customize the web download page to match your company or studio's brand identity. Instead of a generic file-sharing page, your recipients will see a professional delivery portal featuring your logo, brand colors, custom navigation, and personalized messages.

This feature is perfect for photographers, freelancers, and agencies who want to provide a seamless, branded client experience.

---

## ⚙️ How it Works

Customizing your download page is as simple as creating a `~/.fastfilelink/brand.json` file. This file acts as your style guide, defining everything from visuals to HTML content. 

> **⚠️ Addon Requirement:** The White-label branding feature relies on our official server infrastructure. It requires the **Brand addon** to be enabled and is not available in the pure offline/open-source build (this limitation only applies if you are using the specifically stripped-down `fflo.com` binary).

### 💡 Recommended Approach: Use the Web Dashboard

Hand-crafting a JSON file with HEX codes and HTML can be tedious and prone to formatting errors. Instead, we highly recommend **[registering for a free account](https://pixiu.nuwainfo.com/cart/product/18/add/?returnUrl=https%3A%2F%2Ffastfilelink.com)** and using our Web UI.

Inside your account settings dashboard, you can configure everything visually. 
* **Zero Local Config:** Once configured online, the `ffl` CLI will automatically fetch and apply your White-label settings whenever you share a file—no local files required!
* **Multiple Themes:** The dashboard allows you to create and save **multiple brand profiles**. You can easily switch between different themes depending on the specific client or project you are delivering files to.

### 🛠️ Manual Approach: Local JSON Schema

If you prefer to keep your configuration strictly local or want to version-control your brand settings, you can manually create a `~/.fastfilelink/brand.json` file. This file acts as your style guide.

Here is a breakdown of the properties you can configure in your JSON file:

#### 1. General & SEO
| Property | Type | Description |
| :--- | :--- | :--- |
| `title` | String | The browser tab title (e.g., `"Mountain Marta Photography"`). |
| `whiteLabelName` | String | An internal identifier or display name for your brand profile. |

#### 2. Visuals & Theme Colors
All colors should be provided as standard HEX codes (e.g., `#ffffff`).

| Property | Type | Description |
| :--- | :--- | :--- |
| `logoUrl` | String (URL) | Direct link to your logo image file. |
| `logoLink` | String (URL) | The URL your client is taken to when they click the logo. |
| `backgroundImageUrl` | String (URL) \| `null` | Optional background image for the page. |
| `backgroundColor` | String | Main page background color. |
| `headerColor` / `footerColor` | String | Background colors for the header and footer bars. |
| `headerTextColor` / `footerTextColor` | String | Text colors for the header and footer areas. |
| `normalTextColor` | String | Default text color for body content. |
| `enhanceTextColor` | String | Accent color used for buttons, active links, or highlighted text. |

#### 3. Custom Navigation (`navItems`)
You can replace the default header links with your own website navigation so clients can easily jump back to your portfolio or contact page.

Provide an array of objects containing `text` and `link`:
```json
"navItems": [
  { "text": "PORTFOLIO", "link": "https://yoursite.com/portfolio" },
  { "text": "CONTACT", "link": "https://yoursite.com/contact" }
]
```

#### 4. Content & Messaging (HTML Supported)
You can inject custom HTML to fully control the layout of your notes and footers.

| Property | Type | Description |
| :--- | :--- | :--- |
| `footerNote` | String (HTML) | The content displayed at the very bottom of the page. Perfect for copyright info, SEO links, or trust badges. |
| `footerAlign` | String | Alignment of the footer content (e.g., `"center"`, `"left"`). |
| `downloadNote` | String (HTML) | A personalized message displayed right above the download button. |
| `downloadNoteTextColor` | String | Specific text color for the download note. |

> **🔒 Note on `downloadNote`:**
> Customizing the `downloadNote` requires a **registered `ffl` account**. If you are an unregistered user, the system will retain the default `ffl` security note here, even if you define it in your JSON.

---

## 📝 Complete Example

Here is a real-world example used by a professional photography studio. It includes custom brand colors, full header navigation, and a rich HTML footer with SEO links and award badges.

```json
{
    "title": "Mountain Marta Photography",
    "whiteLabelName": "Marta",
    "logoUrl": "https://static.showit.co/200/NgUo1QbjRHi1_vqrSVj32A/158241/final_tree.png",
    "logoLink": "https://mountainmartaphotography.com/about",
    "backgroundImageUrl": null,
    "backgroundColor": "#ffffff",
    "headerColor": "#ecebe7",
    "headerTextColor": "#4d6c64",
    "footerColor": "#ecebe7",
    "footerTextColor": "#4d6c64",
    "normalTextColor": "#4d6c64",
    "enhanceTextColor": "#cb7343",
    "footerAlign": "center",
    "navItems": [
        { "text": "HOME", "link": "https://mountainmartaphotography.com/#/" },
        { "text": "ABOUT", "link": "https://mountainmartaphotography.com/about" },
        { "text": "PORTFOLIO", "link": "https://mountainmartaphotography.com/portfolio" },
        { "text": "PRICING", "link": "https://mountainmartaphotography.com/colorado-elopement-pricing" },
        { "text": "KIND WORDS", "link": "https://mountainmartaphotography.com/#kind-words" },
        { "text": "BLOG", "link": "https://mountainmartaphotography.com/blog/" },
        { "text": "CONTACT!", "link": "https://mountainmartaphotography.com/#contact" }
    ],
    "downloadNote": "<p>For mountain-loving couples who want to celebrate their love with a meaningful and intentional day!</p>",
    "downloadNoteTextColor": "#4d6c64",
    "footerNote": "<p>&nbsp;</p>\r\n<hr />\r\n<table border=\"0\" cellpadding=\"1\" cellspacing=\"1\" style=\"width:900px\">\r\n\t<tbody>\r\n\t\t<tr>\r\n\t\t\t<td style=\"text-align:left; vertical-align:top; width:300px\">\r\n\t\t\t<p><a href=\"https://mountainmartaphotography.com/\">Colorado Elopement Photographer</a></p>\r\n\t\t\t<p><a href=\"https://mountainmartaphotography.com/adventure-elopement-photographer\">Adventure Elopement Photographer</a></p>\r\n\t\t\t<p><a href=\"https://mountainmartaphotography.com/ski-wedding-photographer\">Ski Wedding Photographer</a></p>\r\n\t\t\t</td>\r\n\t\t\t<td style=\"text-align:center; vertical-align:top; width:600px\">\r\n\t\t\t<p><img alt=\"Legend Award\" src=\"https://static.showit.co/200/Afi0gEY1igOebNXeS3Zuuw/158241/legendawardwinnerbadge.png\" style=\"height:100px; width:100px\" /><img alt=\"Featured On\" src=\"https://static.showit.co/200/Ugl-VK5IQe-hykofgXQ90Q/158241/ww_badge_featuredon_2.png\" style=\"height:100px; width:100px\" /></p>\r\n\t\t\t</td>\r\n\t\t</tr>\r\n\t</tbody>\r\n</table>\r\n<hr />\r\n<p>&copy; 2026 Mountain Marta Photography</p>"
}
```
*(Note: The `footerNote` HTML has been slightly condensed in this snippet for readability, but fully supports tables, images, and embedded styling).*

Fields Guide:
<img width="1448" height="1086" alt="BrandingFields" src="https://github.com/user-attachments/assets/e85ac95b-0bce-4168-a9f1-833c82965bd3" />
