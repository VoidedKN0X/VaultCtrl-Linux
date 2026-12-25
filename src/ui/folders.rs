// SPDX-License-Identifier: GPL-3.0-only
//! Folders: add, rename and delete (items in a deleted folder move to "No folder", as on the server).

use std::rc::Rc;

use adw::prelude::*;

use crate::i18n::{f, n_, t};
use crate::rt;
use crate::ui::widgets::*;
use crate::ui::window::{Changed, Window};

fn run(w: &Window, msg: &'static str, fut: impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static) {
    let w = w.clone();
    rt::spawn_local(async move {
        match rt::run(fut).await {
            Ok(()) => {
                w.toast(t(msg));
                w.refresh().await;
            }
            Err(e) => {
                w.toast(&crate::i18n::err(&e));
                // (A lost answer was looked up with a sync.)
                w.refresh().await;
            }
        }
    });
}

pub fn page(w: &Window) -> adw::NavigationPage {
    let (sw, col) = page_column();
    let holder = vbox(0);
    col.append(&holder);
    let render: Rc<dyn Fn()> = {
        let (w, holder) = (w.clone(), holder.clone());
        Rc::new(move || {
            clear(&holder);
            let v = w.vault();
            if v.folders.is_empty() {
                holder.append(&message_view("folder-symbolic", t("No folders yet"), Some(t("Folders keep your vault tidy. Tap + to add one."))));
                return;
            }
            let lb = list();
            for fo in &v.folders {
                let n = v.items.iter().filter(|i| i.deleted.is_none() && i.folder_id.as_deref() == Some(fo.id.as_str())).count();
                let r = row(Some("folder-symbolic"), &fo.name, Some(&crate::i18n::plural(n as i64, "{n} item", "{n} items", &[])));
                let ren = gtk::Button::builder().icon_name("document-edit-symbolic").tooltip_text(t("Rename")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
                {
                    let (w, id, name) = (w.clone(), fo.id.clone(), fo.name.clone());
                    ren.connect_clicked(move |_| {
                        let (w2, id2) = (w.clone(), id.clone());
                        ask_text(w.widget(), t("Rename folder"), None, &name, t("Rename"), move |new| {
                            let Some(s) = w2.session() else { return };
                            let id3 = id2.clone();
                            run(&w2, n_("Folder renamed"), async move { s.save_folder(Some(&id3), &new).await });
                        });
                    });
                }
                r.add_suffix(&ren);
                let del = gtk::Button::builder().icon_name("user-trash-symbolic").tooltip_text(t("Delete")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
                {
                    let (w, id, name) = (w.clone(), fo.id.clone(), fo.name.clone());
                    del.connect_clicked(move |_| {
                        let (w2, id2) = (w.clone(), id.clone());
                        confirm(w.widget(), &f("Delete {name}?", &[("name", &name)]), Some(t("Its items aren't deleted: they move to \"No folder\".")), t("Delete"), true, move || {
                            let Some(s) = w2.session() else { return };
                            let id3 = id2.clone();
                            run(&w2, n_("Folder deleted"), async move { s.delete_folder(&id3).await });
                        });
                    });
                }
                r.add_suffix(&del);
                lb.append(&r);
            }
            holder.append(&lb);
        })
    };
    render();
    let weak = holder.downgrade();
    w.subscribe(&holder, move |c| {
        if weak.upgrade().is_none() {
            return false;
        }
        if *c == Changed::Vault {
            render();
        }
        true
    });
    let add = square("list-add-symbolic", t("New folder"));
    {
        let w = w.clone();
        add.connect_clicked(move |_| {
            let w2 = w.clone();
            ask_text(w.widget(), t("New folder"), None, "", t("Add"), move |name| {
                let Some(s) = w2.session() else { return };
                run(&w2, n_("Folder added"), async move { s.save_folder(None, &name).await });
            });
        });
    }
    sub_page(t("Folders"), "folders", &sw, &[add.upcast_ref()])
}
